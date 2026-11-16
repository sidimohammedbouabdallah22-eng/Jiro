"""Read-only Linux service observations; not host stability or remote attestation."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import time

PROPERTIES = ('ActiveState','SubState','MainPID','User','Group','MemoryMax','TasksMax',
              'LimitNOFILE','LimitNOFILESoft','NoNewPrivileges','ProtectSystem',
              'ProtectHome','PrivateTmp','PrivateDevices','CapabilityBoundingSet')


def digest(path):
    # Executable hashing deliberately follows /proc/PID/exe to the running inode.
    result=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1<<20),b''): result.update(block)
    return result.hexdigest()


def read(path):
    with Path(path).open('rb') as stream: data=stream.read((1<<20)+1)
    if len(data)>1<<20: raise ValueError('observation_file_too_large')
    return data


def properties(unit):
    if unit!='openwaf.service' and not re.fullmatch(r'owaf-joint-[a-f0-9]{8}-gateway\.service',unit):
        raise ValueError('unsupported_service')
    result=subprocess.run(['systemctl','show',unit,'--no-pager',
        '--property='+','.join(PROPERTIES)],capture_output=True,check=True,timeout=10)
    if len(result.stdout)>1<<20: raise ValueError('service_output_too_large')
    values={}
    for line in result.stdout.decode('utf-8').splitlines():
        key,separator,value=line.partition('=')
        if not separator or key not in PROPERTIES or key in values: raise ValueError('invalid_service_properties')
        values[key]=value
    if set(values)!=set(PROPERTIES): raise ValueError('missing_service_properties')
    return values


def start_ticks(raw):
    # comm may contain spaces and closing parentheses; fields follow its last ).
    fields=raw.decode('utf-8').rsplit(')',1)[1].split()
    if len(fields)<20: raise ValueError('invalid_process_identity')
    return int(fields[19])


def config_argument(raw):
    arguments=raw.rstrip(b'\0').decode('utf-8').split('\0');values=[]
    for index,arg in enumerate(arguments[1:],1):
        if arg.startswith('-config='): values.append(arg.split('=',1)[1])
        elif arg=='-config':
            if index+1>=len(arguments): raise ValueError('missing_policy_argument')
            values.append(arguments[index+1])
    if len(values)!=1 or not Path(values[0]).is_absolute(): raise ValueError('ambiguous_policy_argument')
    return Path(values[0]).resolve(strict=True)


def finite(value):
    return isinstance(value,str) and value.isdecimal() and 0<int(value)<(1<<63)-1


def evaluate(facts,expected_sha256):
    service=facts['service'];status=facts['process_status'];checks={}
    checks['service_active']=service['ActiveState']=='active' and service['SubState']=='running'
    checks['expected_running_binary']=facts['running_sha256']==facts['installed_sha256']==expected_sha256 and facts['expected_executable_path']
    checks['expected_policy_file']=facts['expected_policy_path'] and facts['policy_unchanged']
    checks['same_process_throughout']=facts['same_process']
    checks['unprivileged_identity']=(service['User']=='openwaf' and service['Group']=='openwaf'
        and len(status.get('Uid',[]))==4 and all(value>0 for value in status['Uid']))
    checks['no_new_privileges']=service['NoNewPrivileges']=='yes' and status.get('NoNewPrivs')==1
    checks['no_capabilities']=service['CapabilityBoundingSet']=='' and status.get('CapEff')==0 and status.get('CapBnd')==0
    checks['filesystem_sandbox']=(service['ProtectSystem']=='strict' and service['ProtectHome'] in ['yes','read-only','tmpfs']
        and service['PrivateTmp'] in ['yes','disconnected'] and service['PrivateDevices']=='yes')
    checks['finite_memory_tasks_files']=all(finite(service[name]) for name in ['MemoryMax','TasksMax','LimitNOFILE','LimitNOFILESoft'])
    return checks


def snapshot(binary,policy,expected_sha256,unit='openwaf.service'):
    if os.name!='posix' or not Path('/proc/self/stat').exists(): raise ValueError('linux_required')
    if not re.fullmatch('[a-f0-9]{64}',expected_sha256): raise ValueError('invalid_expected_digest')
    binary=Path(binary).resolve(strict=True);policy=Path(policy).resolve(strict=True)
    service=properties(unit);pid=int(service['MainPID'])
    if pid<=0: raise ValueError('service_has_no_running_process')
    proc=Path('/proc')/str(pid);before=start_ticks(read(proc/'stat'))
    policy_sha=digest(policy);status={}
    for line in read(proc/'status').decode('utf-8').splitlines():
        key,_,value=line.partition(':')
        if key=='Uid': status[key]=[int(item) for item in value.split()]
        elif key=='NoNewPrivs': status[key]=int(value.strip())
        elif key in ['CapEff','CapBnd']: status[key]=int(value.strip(),16)
    running_sha=digest(proc/'exe')
    facts=dict(service=service,process_status=status,running_sha256=running_sha,installed_sha256=digest(binary),
        expected_executable_path=Path(os.readlink(proc/'exe'))==binary,
        expected_policy_path=config_argument(read(proc/'cmdline'))==policy,
        policy_unchanged=policy_sha==digest(policy),
        same_process=(start_ticks(read(proc/'stat'))==before and properties(unit)['MainPID']==str(pid)
                      and digest(proc/'exe')==running_sha))
    checks=evaluate(facts,expected_sha256)
    identity=lambda path:hashlib.sha256(b'jiro-host-observation-v1\0'+read(path).strip()).hexdigest()
    return dict(schema=1,kind='linux-service-observation',observed_at=time.time(),scope='lab',service_unit=unit,
        facts=facts,checks=checks,passed=all(checks.values()),server_sha256=running_sha,policy_sha256=policy_sha,
        host_identity_sha256=identity('/etc/machine-id'),boot_identity_sha256=identity('/proc/sys/kernel/random/boot_id'),
        process_start_ticks=before,resources={key:int(service[key]) if finite(service[key]) else None
            for key in ['MemoryMax','TasksMax','LimitNOFILE','LimitNOFILESoft']},
        platform_stability_qualified=False,capacity_qualification=False,actual_deployment_qualified=False,
        trust='local-root-observation-not-remote-attestation')
