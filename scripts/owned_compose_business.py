"""Compose lifecycle for the checksum-pinned gateway in the owned WSL lab."""
import json
import os
import re
import shlex
import shutil


def compose(root, command, *args):
    return command(['docker', 'compose', '--project-name', 'jiro-business-'+root.name.rsplit('-',1)[1],
                    '--file', root/'business-compose.json', *args])


def service_detail(root, command, name):
    container = compose(root, command, 'ps', '--quiet', name)
    assert re.fullmatch('[0-9a-f]{64}', container)
    result, = json.loads(command(['docker','inspect',container]))
    return result


def start(root, f, commands, image, command):
    assert re.fullmatch(r'jiro:2\.0\.0-preview\.[0-9]+',image['tag'])
    assert re.fullmatch(r'sha256:[0-9a-f]{64}',image['id'])
    command(['docker','load','-i',image['path']])
    assert command(['docker','image','inspect','--format={{.Id}}',image['tag']])==image['id']
    credentials=root/'compose-credentials'
    credentials.mkdir(mode=0o700)
    for name in ('admin-token','event-token','proxy.pem','proxy.key'):
        target=credentials/name
        shutil.copyfile(root/name,target)
        target.chmod(0o400)
        os.chown(target,10001,10001)
    os.chown(credentials,10001,10001)
    state=root/'state'
    os.chown(state,10001,10001)
    os.chown(state/'policy.json',10001,10001)
    tag=root.name.rsplit('-',1)[1]
    services={}
    for name, (argv, memory) in commands.items():
        options=[word.replace(str(state),'/var/lib/jiro')
                 .replace('${CREDENTIALS_DIRECTORY}','/run/jiro-lab')
                 .replace(str(root/'proxy.pem'),'/run/jiro-lab/proxy.pem')
                 .replace(str(root/'proxy.key'),'/run/jiro-lab/proxy.key')
                 for word in shlex.split(argv)[1:]]
        service=dict(image=image['tag'],platform='linux/amd64',pull_policy='never',
                     network_mode='host',user='10001:10001',read_only=True,
                     cap_drop=['ALL'],security_opt=['no-new-privileges:true'],
                     tmpfs=['/tmp:rw,noexec,nosuid,size=64m'],mem_limit=f'{memory}m',
                     pids_limit=256,stop_grace_period='30s',command=options,
                     volumes=[f'{state}:/var/lib/jiro',f'{credentials}:/run/jiro-lab:ro'],
                     cgroup_parent='jiro-m4.slice')
        if f['isolated_gateway']:
            service.update(cgroup_parent=f'jiro-isolated-{tag}.slice',cpuset='4-6')
        if name=='gateway':
            service.update(cpus=2.5,environment={'GOMAXPROCS':'3'})
        else:
            service['entrypoint']=['/usr/local/bin/event-collector']
        services[name]=service
    path=root/'business-compose.json'
    path.write_text(json.dumps(dict(services=services),indent=2))
    path.chmod(0o600)
    compose(root,command,'config','--quiet')
    compose(root,command,'up','--detach','--no-build','--pull','never')
    proof={}
    for name in services:
        detail=service_detail(root,command,name)
        assert detail['Image']==image['id'] and detail['Config']['User']=='10001:10001'
        assert detail['HostConfig']['ReadonlyRootfs'] and detail['HostConfig']['NetworkMode']=='host'
        assert detail['State']['Pid']>0 and detail['State']['Running']
        proof[name]=dict(image=detail['Image'],user=detail['Config']['User'],pid=detail['State']['Pid'],
                         compose_project=detail['Config']['Labels']['com.docker.compose.project'])
    return proof
