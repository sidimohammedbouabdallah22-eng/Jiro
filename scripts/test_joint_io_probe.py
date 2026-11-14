"""Diagnostic pressure bounds, error privacy and non-qualification contracts."""
import copy
import hashlib
import importlib.util
import json
import io
import tarfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joint_io_probe as probe


def status():
    return dict(storage=dict(healthy=True,last_error='',pending_writes=0,queued=0,queue_dropped=0,
        write_failed=0,committed_records=1,committed_occurrences=1,ingest_timeouts=0,write_retries=0,
        max_commit_ms=1,export=dict(healthy=True,last_error='',pending_records=0,pending_bytes=0,
        acked_records=1,acked_occurrences=1,attempts=1,failures=0)))


class JointIOTests(unittest.TestCase):
    def test_error_classes_do_not_persist_credentials_or_guess_local_stage(self):
        self.assertEqual(probe.error_class('context deadline exceeded'),'local_deadline_ambiguous')
        self.assertEqual(probe.error_class('collector request failed (network, TLS or timeout)'),'collector_transport')
        self.assertEqual(probe.error_class('collector returned HTTP 503'),'collector_http')
        for text in ['Bearer private-token https://host.invalid/?secret=private-token',
                     'collector acknowledgement private-token', 'database is locked private-token']:
            self.assertNotIn('private-token',probe.error_class(text))
        self.assertEqual(probe.error_class('unknown error'),'redacted_other')

    def test_status_projection_omits_unapproved_fields_and_raw_error_text(self):
        raw=status();raw['storage'].update(last_error='private-token',password='private-token')
        raw['storage']['export'].update(last_error='private-token',endpoint='https://private-token.invalid')
        value=probe.safe_status(raw)
        self.assertNotIn('private-token',json.dumps(value))
        self.assertEqual(value['storage']['error_class'],'redacted_other')
        self.assertNotIn('endpoint',value['export'])
        self.assertNotIn('last_error',value['storage'])

    def test_malformed_counters_cannot_be_successful_status_observations(self):
        for bad in [float('nan'),float('inf'),-1,True,None]:
            raw=status();raw['storage']['max_commit_ms']=bad
            with self.assertRaises(AssertionError):probe.safe_status(raw)

    def test_real_pressure_is_paced_bounded_and_read_back(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);result=probe.pressure(root,1)
            self.assertTrue(result['completed'] and result['file_verified'])
            data=(root/'io-pressure.bin').read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(),result['file_sha256'])
            self.assertLessEqual(len(data),16<<20)
            rows=[json.loads(line) for line in (root/'io-pressure.jsonl').read_text().splitlines()]
            self.assertGreater(len(rows),0)
            self.assertEqual(result['written_bytes'],len(rows)*(1<<20))
            for a,b in zip(rows,rows[1:]):self.assertGreaterEqual(b['started']-a['finished'],.249)

    def test_failed_sync_does_not_publish_success(self):
        with tempfile.TemporaryDirectory() as directory,patch.object(probe.os,'fsync',side_effect=OSError('failure')):
            root=Path(directory)
            with self.assertRaises(OSError):probe.pressure(root,1)
            self.assertFalse((root/'io-pressure-result.json').exists())

    def test_pressure_cannot_overwrite_existing_file_or_accept_unbounded_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sentinel=root/'io-pressure.bin';sentinel.write_bytes(b'preserve')
            with self.assertRaises(FileExistsError):probe.pressure(root,1)
            self.assertEqual(sentinel.read_bytes(),b'preserve')
            for bad in [0,91,True]:
                with self.assertRaises(ValueError):probe.pressure(root,bad)

    def test_bound_evidence_and_false_completion_claims(self):
        spec=importlib.util.spec_from_file_location('io_check',Path(__file__).with_name('check-browser-nat-evidence.py'))
        check=importlib.util.module_from_spec(spec);spec.loader.exec_module(check)
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory);names=['nat-baseline','nat-joint-reference','nat-joint-io','nat-joint-recovery']
            report=dict(lab_environment='wsl2',qualification_performed=False,abuse_profile_qualified=False,external_source_profile_qualified=False,
                sources={'joint_io_probe.py':'x','joint_io_host.ps1':'x'},phases=[],capture={},joint_io_protocol=dict(schema=1,seconds=60,profiles=names,pressure_write_mib=1,pressure_file_mib=16,pressure_interval_seconds=.25,pressure_ceiling_seconds=90))
            samples=[]
            def save(name,value,lines=False):
                (out/name).write_text('\n'.join(json.dumps(v) for v in value) if lines else json.dumps(value))
                return hashlib.sha256((out/name).read_bytes()).hexdigest()
            for i,name in enumerate(names):
                wall,mono=1000+i*70,10+i*70;save(name+'.json',dict(epoch_wall_ms=(wall+1)*1000))
                report['phases'].append(dict(name=name,seconds=60,waves=4,guest_begin=dict(time=wall,monotonic=mono),guest_end=dict(time=wall+60,monotonic=mono+60),host_clock_begin=dict(before=wall-.01,after=wall+.01),host_clock_end=dict(before=wall+59.99,after=wall+60.01),browser_result=name+'.json'))
                for offset in [1,59]:
                    value=probe.safe_status(status());value.update(monotonic=mono+offset+.001,wall=wall+offset+.001,elapsed_ms=1)
                    samples.append(dict(monotonic=mono+offset,time=wall+offset,collection_ms=10,storage_observation=value))
            host=[dict(schema=1,available=True,host_wall_begin_ms=t*1000,host_wall_end_ms=(t+1)*1000,values={k:dict(value=1,status=0) for k in ['disk_seconds_per_transfer','disk_queue_length','available_memory_mib','host_cpu_percent']}) for t in range(990,1280,6)]
            a=save('host-io.private.jsonl',host,True);b=save('host-io-result.json',dict(schema=1,completed=True,samples=len(host),stopped_by='request'))
            report['host_io_observation']=dict(completed=True,files={'host-io.private.jsonl':a,'host-io-result.json':b})
            trace=[dict(started=t,finished=t+.1,bytes=1<<20,write_ms=0,sync_ms=100) for t in [150.2,209.1]]
            result=dict(schema=1,completed=True,file_verified=True,stopped_by='request',writes=2,written_bytes=2<<20,file_bytes=2<<20,file_sha256='b'*64,begin=150.1,end=209.3)
            report['capture']={'io-pressure.jsonl':save('io-pressure.jsonl',trace,True),'io-pressure-result.json':save('io-pressure-result.json',result)}
            report['phases'][2]['io_pressure']=dict(unit_stopped=True,result=result)
            self.assertEqual(check.joint_io_evidence(report,out,samples)['pressure_writes'],2)
            mutations=[lambda r,s:r.update(qualification_performed=True),lambda r,s:r.update(abuse_profile_qualified=True),lambda r,s:r['joint_io_protocol'].update(seconds=300),lambda r,s:r['host_io_observation'].update(completed=False),lambda r,s:r['phases'][2]['io_pressure'].update(unit_stopped=False),lambda r,s:r['capture'].update({'io-pressure.jsonl':'0'*64}),lambda r,s:s[0]['storage_observation'].update(available=False),lambda r,s:s[0]['storage_observation']['export'].update(error_class='unredacted secret')]
            for mutate in mutations:
                changed,rows=copy.deepcopy(report),copy.deepcopy(samples);mutate(changed,rows)
                with self.assertRaises(AssertionError):check.joint_io_evidence(changed,out,rows)

    def test_whole_checker_reaches_native_io_validator(self):
        spec=importlib.util.spec_from_file_location('io_branch_check',Path(__file__).with_name('check-browser-nat-evidence.py'))
        check=importlib.util.module_from_spec(spec);spec.loader.exec_module(check)
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory);(out/'source').mkdir();server=b'fixture-server';browser=b'fixture-browser';guest=b"f['io_schema']=1"
            package=out/'package.tar'
            with tarfile.open(package,'w') as archive:
                info=tarfile.TarInfo('usr/lib/openwaf/waf-server');info.size=len(server);archive.addfile(info,io.BytesIO(server))
            sha=lambda data:hashlib.sha256(data).hexdigest()
            Path(str(package)+'.sha256').write_text(sha(package.read_bytes()))
            (out/'source/browser-nat.cjs').write_bytes(browser);(out/'source/m4_joint_business_guest.py').write_bytes(guest)
            (out/'resources.jsonl').write_bytes(b'{}\n')
            for name in ['requests.json','files.json']:(out/name).write_text('[]')
            report=dict(completed=True,abuse_endurance=True,cleanup=dict(restored=True),lanes_cleanup=dict(stopped=True),vm_powered_off=True,original_cpu_restored=True,vcpus=4,guest_logical_cpus=4,screen_only=True,business_pilot_started=False,
                package_sha256=sha(package.read_bytes()),server_sha256=sha(server),sources={'m4_joint_business_guest.py':sha(guest)},browser_source_sha256=sha(browser),original_policy=dict(applications=[]),restored_policy=dict(applications=[]),customers_before=[],customers_after=[],store_before=dict(orders=0,order_detail=0),store_after=dict(orders=0,order_detail=0),spool_before=dict(files=0),spool_after=dict(files=0,bytes=0),
                lanes={name:dict(peer=peer) for name,peer in [('upload','127.0.0.2'),('storefront','127.0.0.3'),('attacker','127.0.0.10'),('second-attacker','127.0.0.11')]},capture=dict(resources_sha256=sha(b'{}\n')),io_schema=1)
            path=out/'result.json';path.write_text(json.dumps(report))
            with patch.object(check,'io_proof',side_effect=RuntimeError('native IO validator reached')) as validator:
                with self.assertRaisesRegex(RuntimeError,'native IO validator reached'):check.check(path,package)
                validator.assert_called_once_with([{}])

    def test_protocol_rejects_endurance_or_unowned_variants(self):
        spec=importlib.util.spec_from_file_location('io_runner',Path(__file__).with_name('qualify-browser-nat.py'))
        runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
        self.assertEqual(runner.joint_io_protocol(60,0,False,True)['seconds'],60)
        for values in [(300,0,False,True),(60,60,False,True),(60,0,True,True),(60,0,False,False),(True,0,False,True)]:
            with self.assertRaises(ValueError):runner.joint_io_protocol(*values)
