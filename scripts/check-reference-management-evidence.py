"""Verify the private HTTPS/MFA reference capture without promoting pilot entry."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import shutil
import subprocess
import tarfile
import tempfile

from deployment_host import evaluate
from deployment_preflight import document,read

MFA_CHECKS={
    'trusted_management_tls','untrusted_ca_rejected','wrong_hostname_rejected','cleartext_management_rejected',
    'enrollment_revokes_weak_session','administrator_mfa_enforced','password_only_rejected','invalid_otp_rejected',
    'strong_session_and_secure_cookie','otp_replay_rejected','required_factor_disable_rejected',
    'monitoring_token_cannot_reset_mfa','factor_reset_revokes_existing_session','recovery_retains_mfa_policy',
    'recovery_session_requires_enrollment','unenrolled_session_cannot_read_policy','reenrollment_uses_new_factor',
    'retired_factor_rejected','recovered_factor_login_passed','password_rotation_revokes_session',
    'retired_password_rejected','rotated_password_factor_login_passed',
}
RECOVERY_CHECKS={
    'account_checkpoint_bytes_restored','new_state_and_binary_paths_activated','tls_authentication_and_collector_assets_restored',
    'audit_prefix_preserved','mfa_policy_restored','restored_factor_and_password_login','restored_password_only_rejected',
    'trusted_management_tls','untrusted_ca_rejected','wrong_hostname_rejected','cleartext_management_rejected',
    'restored_service_hardening_and_identity','restored_monitoring_and_application_canaries',
}
BROWSER_CHECKS={'untrusted_ca_rejected','wrong_hostname_rejected','trusted_https_loaded',
                'password_only_no_privileged_session','local_mfa_ui_recovery','logout_revoked'}
TLS_CHECKS={'invalid_key_degrades_management_health','valid_serving_certificate_retained',
            'recovery_credential_still_works','valid_key_restores_management_health','original_certificate_restored'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive_files(path):
    files={}
    names=set()
    total=0
    with tarfile.open(path,'r:gz') as archive:
        for member in archive:
            name=PurePosixPath(member.name)
            if (name.is_absolute() or '..' in name.parts or '\\' in member.name
                or not name.parts or name.parts[0] not in ('management','sources') or member.name in names):
                raise ValueError('unsafe capture member')
            names.add(member.name)
            if len(names)>4096 or not (member.isdir() or member.isfile()):
                raise ValueError('unsupported capture member')
            total+=member.size
            if member.size<0 or member.size>64<<20 or total>192<<20:
                raise ValueError('capture budget exceeded')
            if member.isfile():
                with archive.extractfile(member) as stream:
                    data=stream.read(member.size+1)
                if len(data)!=member.size:
                    raise ValueError('truncated capture member')
                files[member.name]=data
    return files


def complete(report,expected):
    assert report['passed'] is True and report['actual_deployment_qualified'] is False
    assert report['business_pilot_started'] is False
    assert set(report['checks'])==expected and all(value is True for value in report['checks'].values())


def certificates(data):
    executable=shutil.which('openssl')
    if executable is None and os.name=='nt':
        candidate=Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
        if candidate.is_file():
            executable=str(candidate)
    if executable is None:
        raise RuntimeError('OpenSSL is required for independent certificate checks')
    prefix='management/'
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        for name in ('root','issuer','admin'):
            (root/(name+'.pem')).write_bytes(data[prefix+'authority/'+name+'.pem'])
        def run(arguments,payload=None):
            return subprocess.run([executable,*map(str,arguments)],input=payload,capture_output=True,timeout=20)
        arguments=['verify','-CAfile',root/'root.pem','-untrusted',root/'issuer.pem']
        assert run([*arguments,'-verify_hostname','console.jiro.test',root/'admin.pem']).returncode==0
        assert run([*arguments,'-verify_hostname','wrong.jiro.test',root/'admin.pem']).returncode!=0
        expected=data[prefix+'authority/admin.pem']+data[prefix+'authority/issuer.pem']
        assert data[prefix+'restored-assets/admin.pem']==expected
        assert data[prefix+'restored-assets/root.pem']==data[prefix+'authority/root.pem']
        public=run(['x509','-in',root/'admin.pem','-pubkey','-noout'])
        private=run(['pkey','-pubout'],data[prefix+'restored-assets/admin.key'])
        assert public.returncode==private.returncode==0 and public.stdout==private.stdout
        der=run(['x509','-in',root/'admin.pem','-outform','DER'])
        assert der.returncode==0
        return sha(der.stdout)


def proof(report,data):
    assert report['passed'] is True and report['scope']=='local-reference-management-qualification'
    for field in ('actual_deployment_qualified','business_pilot_started','platform_stability_qualified',
                  'capacity_qualification','identity_provider_qualified','human_factor_custody_qualified'):
        assert report[field] is False
    assert report['management_origin']=='https://console.jiro.test:32818' and report['mfa_enforced'] is True
    assert report['host_observation_passed'] is True
    assert re.fullmatch(r'[a-f0-9]{64}',report['server_sha256'])
    for name,expected in report['sources'].items():
        assert '/' not in name and '\\' not in name and sha(data['sources/'+name])==expected
    prefix='management/'
    mfa=document(data[prefix+'mfa-result.json'])
    recovery=document(data[prefix+'recovery-result.json'])
    complete(mfa,MFA_CHECKS)
    complete(recovery,RECOVERY_CHECKS)
    complete(document(data[prefix+'tls-reload-result.json']),TLS_CHECKS)
    for rotation in ('before_backup_rotation','after_restore_rotation'):
        assert recovery[rotation]==dict(new_recovery_credential_accepted=True,retired_recovery_credential_rejected=True)
    executable=set()
    browser_steps=[]
    for name in ('browser-before-repeat-result.json','browser-restored-result.json'):
        browser=document(data[prefix+name])
        assert browser['passed'] is True and browser['phase']=='management-local'
        assert browser['ignore_https_errors'] is False and browser['private_homes_removed'] is True
        assert browser['browser_user']=='qualifier' and set(browser['checks'])==BROWSER_CHECKS
        assert all(value is True for value in browser['checks'].values())
        assert browser['identity']==dict(role='administrator',method='local',strong=True,secure_cookie=True)
        assert browser['ca_sha256']==sha(data[prefix+'trust/root.pem'])
        assert browser['runner_sha256']==sha(data['sources/identity-recovery.cjs'])
        executable.add(browser['browser_executable_sha256'])
        assert type(browser['local_step']) is int and browser['local_step']>0
        browser_steps.append(browser['local_step'])
    assert len(executable)==1
    assert browser_steps[1]>browser_steps[0]
    backup=document(data[prefix+'gateway-backup/manifest.json'])
    assert sha(data[prefix+'gateway-backup/manifest.json'])==recovery['backup_manifest_sha256']
    members=set()
    for member in backup['files']:
        name=member['path']
        assert name not in members and not PurePosixPath(name).is_absolute() and '..' not in PurePosixPath(name).parts
        members.add(name)
        raw=data[prefix+'gateway-backup/'+name]
        assert len(raw)==member['size'] and sha(raw)==member['sha256']
    assert sha(data[prefix+'gateway-backup/bin/waf-server'])==report['server_sha256']
    assert sha(data[prefix+'gateway-backup/state/policy.json'])==report['policy_sha256']
    assert data[prefix+'active-snapshot/policy.json']==data[prefix+'gateway-backup/state/policy.json']
    assets=document(data[prefix+'assets-checkpoint/manifest.json'])
    assert sha(data[prefix+'assets-checkpoint/manifest.json'])==recovery['assets_manifest_sha256']
    for name,facts in assets.items():
        source=data[prefix+'assets-checkpoint/'+name]
        assert sha(source)==facts['sha256'] and len(source)==facts['bytes']
        assert data[prefix+'restored-assets/'+name]==source
    original=data[prefix+'bootstrap-before-backup-before.private']
    backed=data[prefix+'gateway-backup/private/admin-token.txt']
    current=data[prefix+'restored-assets/admin-token']
    assert len(original)>=32 and len(backed)>=32 and len(current)>=32
    assert len({original,backed,current})==3
    assert backed==data[prefix+'bootstrap-before-backup-candidate.private']==data[prefix+'bootstrap-after-restore-before.private']
    assert current==data[prefix+'bootstrap-after-restore-candidate.private']
    accounts=document(data[prefix+'active-snapshot/accounts.json'])
    checkpoint=document(data[prefix+'gateway-backup/state/policy.json.accounts.json'])
    assert sha(data[prefix+'gateway-backup/state/policy.json.accounts.json'])==recovery['account_checkpoint_sha256']
    factor=document(data[prefix+'administrator-factor.private.json'])
    retired=document(data[prefix+'retired-factor.private.json'])
    assert accounts['require_admin_mfa'] is checkpoint['require_admin_mfa'] is True
    administrator=next(account for account in accounts['accounts'] if account['username']==factor['username'])
    previous=next(account for account in checkpoint['accounts'] if account['username']==factor['username'])
    assert administrator['role']=='administrator' and administrator['disabled'] is False and administrator['mfa_enabled'] is True
    assert administrator['mfa_secret']==previous['mfa_secret']==factor['secret']!=retired['secret']
    assert administrator['hash']==previous['hash'] and factor['password']!=retired['password']
    assert administrator['mfa_last_step']>=previous['mfa_last_step']
    assert browser_steps[0]<=previous['mfa_last_step']<browser_steps[1]<=administrator['mfa_last_step']
    assert data[prefix+'active-snapshot/audit.jsonl'].startswith(data[prefix+'gateway-backup/state/policy.json.audit.jsonl'])
    audit=[document(line) for line in data[prefix+'active-snapshot/audit.jsonl'].splitlines()]
    operations={record['operation'] for record in audit if record['outcome']=='success'}
    assert {'account.mfa.enable','account.mfa.recover','account.activate'}<=operations
    host=document(data[prefix+'active-snapshot/host-observation.json'])
    assert host['passed'] is True and host['server_sha256']==report['server_sha256'] and host['policy_sha256']==report['policy_sha256']
    assert host['checks']==evaluate(host['facts'],report['server_sha256']) and all(value is True for value in host['checks'].values())
    assert host['actual_deployment_qualified'] is host['platform_stability_qualified'] is host['capacity_qualification'] is False
    return dict(backup_members=len(members),audit_records=len(audit),browser_phases=2)


def check(path):
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    report=document(read(path))
    capture=path.parent/'management.private.tar.gz'
    if capture.stat().st_size>256<<20:
        raise ValueError('compressed capture budget exceeded')
    with capture.open('rb') as stream:
        assert hashlib.file_digest(stream,'sha256').hexdigest()==report['capture_sha256']
    data=archive_files(capture)
    result=proof(report,data)
    assert certificates(data)==report['served_certificate_sha256']
    mutations=[lambda value:value.update(passed=False),lambda value:value.update(actual_deployment_qualified=True),
               lambda value:value.update(business_pilot_started=True),lambda value:value.update(mfa_enforced=False),
               lambda value:value.update(human_factor_custody_qualified=True)]
    for mutate in mutations:
        changed=copy.deepcopy(report)
        mutate(changed)
        try:
            proof(changed,data)
        except (AssertionError,KeyError,ValueError):
            continue
        raise AssertionError('invalid management qualification claim accepted')
    attachments=[
        ('management/mfa-result.json',lambda value:value['checks'].update(recovery_session_requires_enrollment=False)),
        ('management/recovery-result.json',lambda value:value['after_restore_rotation'].update(retired_recovery_credential_rejected=False)),
        ('management/browser-restored-result.json',lambda value:value.update(ignore_https_errors=True)),
        ('management/browser-before-repeat-result.json',lambda value:value['identity'].update(strong=False)),
        ('management/active-snapshot/accounts.json',lambda value:value.update(require_admin_mfa=False)),
        ('management/active-snapshot/host-observation.json',lambda value:value['facts']['process_status'].update(CapBnd=1)),
    ]
    for name,mutate in attachments:
        changed=dict(data)
        value=document(changed[name])
        mutate(value)
        changed[name]=json.dumps(value).encode()
        try:
            proof(report,changed)
        except (AssertionError,KeyError,ValueError):
            continue
        raise AssertionError('invalid management attachment accepted')
    for name in ('management/gateway-backup/bin/waf-server','management/active-snapshot/audit.jsonl',
                 'management/restored-assets/admin-token','management/restored-assets/admin.key'):
        changed=dict(data)
        changed[name]=b'invalid captured member'
        try:
            proof(report,changed)
        except (AssertionError,KeyError,ValueError):
            continue
        raise AssertionError('changed recovery member accepted')
    replay=dict(data)
    replay['management/browser-restored-result.json']=data['management/browser-before-repeat-result.json']
    try:
        proof(report,replay)
    except (AssertionError,KeyError,ValueError):
        pass
    else:
        raise AssertionError('replayed pre-restore browser capture accepted')
    return dict(passed=True,scope='local-reference-management-verification',actual_deployment_qualified=False,
        business_pilot_started=False,independent_security_review_complete=False,negative_claims_rejected=len(mutations)+len(attachments)+5,
        checker_sha256=sha(Path(__file__).read_bytes()),
        verified_private_ca_and_key=True,verified_factor_and_credential_restoration=True,**result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report',type=Path)
    args=parser.parse_args()
    result=check(args.report)
    (args.report.parent/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
