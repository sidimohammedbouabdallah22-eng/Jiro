"""Synthetic pilot-entry tests, included in the test_pilot*.py CI suite."""
import copy
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import os
import ssl
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import patch

import deployment_preflight as preflight
import pilot


class DeploymentPreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.now=1794480000.0
        self.plan_path=self.root/'deployment.json';self.report_path=self.root/'entry.json'
        self.config=dict(schema=2,pilot_id='test-only',owner='Synthetic operator',host='Synthetic host',
            management_url='https://console.test',token_file=str(self.root/'absent-token'),policy_revision=7,application_ids=['business'],
            oidc_issuer='https://idp.test/realm',canaries=[dict(name='business',url='https://app.test/canary',status=200,sha256='f'*64)],
            readiness=dict(plan_file=str(self.plan_path),plan_sha256='0'*64,report_file=str(self.report_path),report_sha256='0'*64))
        self.plan=dict(schema=1,deployment_id='test-only',operator='Synthetic operator',scope='deployment',
            package_sha256='a'*64,server_sha256='b'*64,policy_sha256='c'*64,policy_revision=7,
            host=dict(name='Synthetic host',identity_sha256='d'*64,failure_domain='synthetic-a'),
            observer=dict(identity_sha256='e'*64,failure_domain='synthetic-b'),
            management_origin='https://console.test',applications=[dict(application_id='business',origin='https://app.test')],
            oidc_issuer='https://idp.test/realm',alert_destination_id='synthetic-recipient',evidence={})

    def write(self,path,value):
        path.write_text(json.dumps(value,indent=2),encoding='utf-8');return hashlib.sha256(path.read_bytes()).hexdigest()

    def reviews(self):
        attachment=self.root/'synthetic-review.md';attachment.write_text('Synthetic test fixture. This is not deployment evidence.')
        reference=dict(path=attachment.name,sha256=hashlib.sha256(attachment.read_bytes()).hexdigest())
        identity=preflight.binding(self.plan,self.config)
        for gate,checks in preflight.GATES.items():
            checks=checks|({'provider_outage_recovery_passed'} if gate=='administrator_recovery' else set())
            record=dict(schema=1,gate=gate,scope='deployment',deployment_sha256=identity,observed_at=self.now,
                reviewed_by='Synthetic external reviewer',review_reference='Synthetic-only review reference',
                observations={name:True for name in checks},blocking_findings=[],attachments=[reference])
            name=gate+'.json';digest=self.write(self.root/name,record);self.plan['evidence'][gate]=dict(path=name,sha256=digest)

    def assessment(self,live=True):
        plan_hash=self.write(self.plan_path,self.plan)
        return preflight.assess(self.plan,plan_hash,self.config,self.root,self.now,live=live)

    def prepared_entry(self):
        self.reviews()
        with patch.object(pilot,'bounded_probe',return_value=(True,{})):
            result=self.assessment()
        self.config['readiness']['plan_sha256']=result['plan_sha256']
        self.config['readiness']['report_sha256']=self.write(self.report_path,result)
        return result

    def test_missing_reviews_block_without_any_network_or_credential_read(self):
        with patch.object(pilot,'bounded_probe') as network:
            result=self.assessment()
        network.assert_not_called();self.assertFalse(result['ready_for_pilot'])
        self.assertEqual(result['gates']['host_stability']['reason'],'review_missing')
        self.assertFalse((self.root/'absent-token').exists())

    def test_live_success_required_in_addition_to_all_bound_reviews(self):
        self.reviews();offline=self.assessment(live=False)
        self.assertTrue(offline['offline_reviews_ready']);self.assertFalse(offline['ready_for_pilot'])
        with patch.object(pilot,'bounded_probe',return_value=(False,{})):
            self.assertFalse(self.assessment()['ready_for_pilot'])
        self.assertTrue(self.prepared_entry()['ready_for_pilot'])
        self.assertFalse(self.prepared_entry()['production_ready'])

    def test_changed_package_policy_alert_target_or_canary_invalidates_reviews(self):
        for mutate in [lambda p,c:p.update(package_sha256='1'*64),lambda p,c:p.update(policy_sha256='2'*64),
                       lambda p,c:p.update(alert_destination_id='other'),lambda p,c:c['canaries'][0].update(sha256='3'*64)]:
            self.plan['evidence']={};self.reviews();original_plan=copy.deepcopy(self.plan);original_config=copy.deepcopy(self.config)
            mutate(self.plan,self.config)
            result=self.assessment(live=False)
            self.assertFalse(result['offline_reviews_ready']);self.assertEqual(result['gates']['capacity']['reason'],'review_subject_changed')
            self.plan,self.config=original_plan,original_config

    def test_lab_scope_shared_failure_domain_and_wrong_revision_block(self):
        self.reviews();self.plan['scope']='lab';self.plan['observer']['failure_domain']=self.plan['host']['failure_domain']
        self.config['policy_revision']=8
        result=self.assessment(live=False)
        for gate in ['deployment_scope','observer_separation','collector_subject']:self.assertFalse(result['gates'][gate]['ok'])

    def update_review(self,gate,mutate):
        path=self.root/(gate+'.json');record=json.loads(path.read_text());mutate(record)
        self.plan['evidence'][gate]['sha256']=self.write(path,record)

    def test_stale_future_blocking_or_self_review_cannot_open_gate(self):
        for mutate,reason in [(lambda r:r.update(observed_at=self.now-31*86400),'review_stale_or_future'),
                              (lambda r:r.update(observed_at=self.now+1),'review_stale_or_future'),
                              (lambda r:r.update(blocking_findings=['open-platform-failure']),'blocking_findings_open'),
                              (lambda r:r.update(reviewed_by=' synthetic OPERATOR '),'independent_reviewer_required')]:
            self.reviews();self.update_review('independent_review',mutate)
            self.assertEqual(self.assessment(live=False)['gates']['independent_review']['reason'],reason)

    def test_known_lab_diagnostic_and_functional_capacity_attachments_rejected(self):
        for gate,summary in [('host_stability',dict(platform_stability_qualified=False)),
                             ('operator_alerts',dict(drill=dict(real_operator_delivery_qualified=False))),
                             ('capacity',dict(functional_only=True)),('business_recovery',dict(scope='lab'))]:
            self.reviews();path=self.root/'summary.json';digest=self.write(path,summary)
            self.update_review(gate,lambda r:r.update(attachments=[dict(path=path.name,sha256=digest)]))
            self.assertFalse(self.assessment(live=False)['gates'][gate]['ok'])

    def test_tampered_and_escaping_evidence_fail_closed_without_leaking_content(self):
        self.reviews();(self.root/'capacity.json').write_text('private-password-fixture')
        self.plan['evidence']['host_stability']=dict(path='../outside-secret.json',sha256='a'*64)
        result=self.assessment(live=False)
        self.assertFalse(result['gates']['capacity']['ok']);self.assertFalse(result['gates']['host_stability']['ok'])
        self.assertNotIn('private-password-fixture',json.dumps(result))

    def test_business_start_requires_fresh_intact_report_before_creating_database(self):
        self.prepared_entry();database=self.root/'pilot.db'
        with self.assertRaises(ValueError):pilot.initialize(database,self.config,self.now+3601)
        self.assertFalse(database.exists())
        self.report_path.write_text('{}')
        with self.assertRaises(ValueError):pilot.initialize(database,self.config,self.now)
        self.assertFalse(database.exists())

    def test_business_entry_persists_mode_and_expiry_does_not_restart_started_window(self):
        self.prepared_entry();database=self.root/'pilot.db'
        with patch.object(pilot,'bounded_probe',return_value=(True,{})):pilot.initialize(database,self.config,self.now)
        db=pilot.connect(database);self.addCleanup(db.close)
        self.assertEqual(db.execute('select mode from entry').fetchone(),('business_pilot',))
        with patch.object(pilot,'bounded_probe',return_value=(True,{'checks':{}})):
            self.assertTrue(pilot.sample(db,self.config)['healthy'])
        # Entry freshness is checked at start; the pinned report remains valid evidence afterward.
        preflight.entry_integrity(self.config)
        attachment=self.root/'synthetic-review.md';original=attachment.read_bytes();attachment.write_bytes(b'changed supporting review')
        with self.assertRaises(ValueError):preflight.entry_integrity(self.config)
        attachment.write_bytes(original)
        self.report_path.write_text('{}')
        self.assertFalse(pilot.sample(db,self.config)['healthy'])

    def test_entry_integrity_runs_inside_supervised_worker_before_network(self):
        class Sender:
            value=None
            def send(self,value):self.value=value
            def close(self):pass
        sender=Sender()
        with patch.object(pilot,'probe') as network:
            pilot.probe_worker(self.config,sender,verify_entry=True)
        network.assert_not_called();self.assertFalse(sender.value[0])
        healthy,detail=pilot.bounded_probe(self.config,timeout=0,verify_entry=True)
        self.assertFalse(healthy);self.assertIn('collector_deadline',detail['checks'])

    def test_copied_live_success_cannot_create_database_when_current_probe_fails(self):
        self.prepared_entry();database=self.root/'pilot.db'
        with patch.object(pilot,'bounded_probe',return_value=(False,{})),self.assertRaises(ValueError):
            pilot.initialize(database,self.config,self.now)
        self.assertFalse(database.exists())

    def test_claimed_ready_report_does_not_hide_new_blocking_review(self):
        report=self.prepared_entry();self.update_review('host_stability',lambda r:r.update(blocking_findings=['kernel-panic-unresolved']))
        plan_hash=self.write(self.plan_path,self.plan);report['plan_sha256']=plan_hash
        self.config['readiness'].update(plan_sha256=plan_hash,report_sha256=self.write(self.report_path,report))
        database=self.root/'pilot.db'
        with patch.object(pilot,'bounded_probe') as network,self.assertRaises(ValueError):
            pilot.initialize(database,self.config,self.now)
        network.assert_not_called();self.assertFalse(database.exists())

    def test_lab_start_is_explicit_and_never_a_business_pilot(self):
        config=dict(self.config,schema=1,qualification_evidence='Synthetic only',capacity_evidence='Synthetic only')
        config.pop('readiness');config.pop('policy_revision');config.pop('application_ids');database=self.root/'lab.db'
        with self.assertRaises(ValueError):pilot.initialize(database,config,self.now)
        self.assertFalse(database.exists());pilot.initialize(database,config,self.now,lab_only=True)
        db=pilot.connect(database);self.addCleanup(db.close)
        result=pilot.assessment(db,self.now)
        self.assertEqual(result['window_mode'],'lab_observation');self.assertFalse(result['business_pilot_ready_for_review'])

    def test_schema2_loader_and_origin_normalization(self):
        path=self.root/'manifest.json';self.write(path,self.config)
        self.assertEqual(pilot.load_manifest(path),self.config)
        self.assertEqual(preflight.origin('https://EXAMPLE.test:443/'),'https://example.test')
        self.assertEqual(preflight.origin('https://[::1]:443/'),'https://[::1]')
        for value in ['http://127.0.0.1','https://name.test/path','https://name.test\n']:
            with self.assertRaises(ValueError):preflight.origin(value)
        with self.assertRaises(ValueError):preflight.document(b'{"schema":1,"schema":2}')

    def test_real_bounded_tls_probe_and_entry_round_trip_on_synthetic_endpoints(self):
        openssl=shutil.which('openssl')
        if not openssl:
            candidate=Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
            if candidate.is_file():openssl=str(candidate)
        if not openssl:self.skipTest('OpenSSL required for isolated TLS fixture')
        certificate=self.root/'fixture.pem';key=self.root/'fixture.key'
        subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost',
            '-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(certificate)],check=True,capture_output=True,timeout=20)
        seen=[];body=b'synthetic stable business canary';issuer=['']
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path,self.headers.get('Authorization')))
                if self.path.endswith('/me'):value=dict(automation_id='synthetic-monitor',scopes=['monitoring:read'],bootstrap=False)
                elif self.path.endswith('/health'):value=dict(ready=True,healthy=True,mode='enforcing',revision=7,checks={'storage':True})
                elif self.path.endswith('/status'):value=dict(revision=7,applications=[dict(application_id='business',mode='enforcing')])
                elif self.path.endswith('/metrics'):value=b'openwaf_requests_total 0\nopenwaf_policy_revision 7\n'
                elif self.path.endswith('/openid-configuration'):value=dict(issuer=issuer[0])
                else:value=body
                encoded=value if isinstance(value,bytes) else json.dumps(value).encode()
                self.send_response(200);self.send_header('Content-Length',str(len(encoded)));self.end_headers();self.wfile.write(encoded)
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(certificate,key)
        server.socket=context.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            address='https://localhost:'+str(server.server_port);issuer[0]=address+'/realm'
            self.config.update(management_url=address,oidc_issuer=issuer[0])
            self.config['canaries'][0].update(url=address+'/canary',sha256=hashlib.sha256(body).hexdigest())
            self.plan.update(management_origin=address,oidc_issuer=issuer[0]);self.plan['applications'][0]['origin']=address
            token=Path(self.config['token_file']);token.write_text('synthetic-monitoring-credential');token.chmod(0o600)
            self.reviews()
            with patch.dict(os.environ,{'SSL_CERT_FILE':str(certificate)}):result=self.assessment(live=True)
            self.assertTrue(result['ready_for_pilot'])
            self.assertTrue(seen)
            self.assertTrue(all(auth==('Bearer synthetic-monitoring-credential' if route.startswith('/api/v1/') else None) for route,auth in seen))
            self.config['readiness']['plan_sha256']=result['plan_sha256'];self.config['readiness']['report_sha256']=self.write(self.report_path,result)
            database=self.root/'synthetic-live-entry.db'
            with patch.dict(os.environ,{'SSL_CERT_FILE':str(certificate)}):pilot.initialize(database,self.config,self.now)
            with closing(sqlite3.connect(database)) as db:self.assertEqual(db.execute('select mode from entry').fetchone(),('business_pilot',))
        finally:
            server.shutdown();server.server_close();thread.join()


if __name__=='__main__':unittest.main()
