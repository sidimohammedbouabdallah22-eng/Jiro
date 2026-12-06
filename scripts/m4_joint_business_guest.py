"""One gateway, two real owned PHP products, private URLs and reversible setup."""
import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import time

import owned_lab_environment


def require_cold_database(path):
    for suffix in ['-journal','-wal','-shm']:
        sidecar=Path(str(path)+suffix)
        try:info=sidecar.lstat()
        except FileNotFoundError:continue
        if not stat.S_ISREG(info.st_mode) or info.st_size:
            raise RuntimeError('nonempty or unsafe database sidecar blocks evidence capture: '+str(sidecar))


def command(args,data=None,check=True):
    p=subprocess.run([str(x) for x in args],input=data,capture_output=True,text=True,timeout=180)
    if check and p.returncode:raise RuntimeError('owned joint command failed: '+str(args[0]))
    return p.stdout.strip()


def save(path,value):path.write_text(json.dumps(value,indent=2));path.chmod(0o600)


def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def docker_file(container,path):
    p=subprocess.run(['docker','cp',container+':'+path,'-'],capture_output=True,timeout=60);assert p.returncode==0
    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as tar:return tar.extractfile(next(m for m in tar if m.isfile())).read()


def io_sample(path, cgroup=False):
    """Retain explicit missing/malformed counters rather than inventing zero I/O."""
    try:
        text=Path(path).read_text()
        if cgroup:
            counters={}
            for line in text.splitlines():
                device,*fields=line.split()
                if not re.fullmatch(r'\d+:\d+',device) or device in counters:raise ValueError()
                values=dict(field.split('=',1) for field in fields)
                counters[device]={key:int(values[key]) for key in ['rbytes','wbytes','rios','wios']}
            values=[v for device in counters.values() for v in device.values()]
        else:
            fields=dict(line.split(':',1) for line in text.splitlines())
            counters={key:int(fields[key]) for key in ['rchar','wchar','syscr','syscw','read_bytes','write_bytes','cancelled_write_bytes']}
            values=counters.values()
        if any(value<0 for value in values):raise ValueError()
        return dict(available=True,counters=counters)
    except OSError:return dict(available=False,reason='unreadable')
    except (ValueError,KeyError):return dict(available=False,reason='malformed')


def restore(root,f):
    if (root/'dolibarr-conf.private.php').exists():
        data=(root/'dolibarr-conf.private.php').read_text()
        command(['docker','exec','-i',f['dolibarr']['containers']['app'],'php','-r',"file_put_contents('/var/www/html/conf/conf.php',stream_get_contents(STDIN));"],data)
        assert hashlib.sha256(docker_file(f['dolibarr']['containers']['app'],'/var/www/html/conf/conf.php')).hexdigest()==digest(root/'dolibarr-conf.private.php')
    if (root/'shop-original.private.json').exists():
        snap=json.loads((root/'shop-original.private.json').read_text())
        current=json.loads(command(['docker','exec','-i','-u','www-data',f['prestashop']['containers']['app'],'php','/tmp/openwaf-joint-domains.php'],json.dumps(dict(operation='restore',snapshot=snap))))
        assert current==snap,'shop URL restoration differs'
    return dict(restored=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('operation',choices=['setup','mark','monitor','capture','cleanup','files','spool','io-start','io-stop','io-worker']);p.add_argument('--root',type=Path,required=True);p.add_argument('--sources',type=Path,required=True)
    args=p.parse_args();root=args.root;tag=root.name.rsplit('-',1)[1]
    assert os.geteuid()==0 and re.fullmatch(r'/var/lib/owaf-joint-[a-f0-9]{8}',str(root))
    assert re.fullmatch(r'/tmp/owaf-joint-[a-f0-9]{8}',str(args.sources))
    environment_kind=owned_lab_environment.environment()
    if args.operation=='mark':print(json.dumps(dict(monotonic=time.monotonic(),time=time.time())));return
    if args.operation=='setup':
        f=json.load(__import__('sys').stdin);assert not root.exists() and shutil.disk_usage('/var/lib').free>2<<30
        assert owned_lab_environment.environment(f)==environment_kind
        if environment_kind=='wsl2':
            f['allocation_profile']=owned_lab_environment.allocation()
        resources=f.get('qualification_resources',dict(max_concurrent=16,max_connections=64))
        assert resources in [dict(max_concurrent=16,max_connections=64),dict(max_concurrent=64,max_connections=128)]
        quota=f.get('gateway_cpu_quota_percent',0);assert quota in [0,200,250]
        parallelism=f.get('gateway_gomaxprocs',0);assert parallelism in [0,2,3]
        isolated=f.get('isolated_gateway',False)
        assert not isolated or environment_kind=='wsl2' and f.get('proxy_tls') and quota==250 and os.cpu_count()>=7
        compose_image=f.get('compose_image')
        assert not compose_image or environment_kind=='wsl2' and f.get('proxy_tls') and quota==250 and parallelism==3
        root.mkdir(mode=0o755);save(root/'fixture.private.json',f)
        spec=importlib.util.spec_from_file_location('business',args.sources/'m4_business_guest.py');h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
        for name in ['dolibarr','prestashop']:
            base=f[name];assert re.fullmatch(r'/var/lib/owaf-business-[a-f0-9]{8}',base['root'])
            assert base['containers']=={kind:base['tag']+'-'+kind for kind in ['db','app']}
            h.start(base,lab_slice='jiro-m4.slice' if environment_kind=='wsl2' else None);command(['systemctl','stop',base['units']['gateway'],base['units']['collector']])
        expected={container for name in ['dolibarr','prestashop'] for container in f[name]['containers'].values()}
        assert set(command(['docker','ps','--format','{{.Names}}']).split())==expected
        f['units']={name:'owaf-joint-'+tag+'-'+name+'.service' for name in ['gateway','collector','monitor']}
        if f.get('joint_io_screen'):
            assert environment_kind=='wsl2'
            f['units']['io']='owaf-joint-'+tag+'-io.service'
            if f.get('sync_trace'):f['units']['trace']='owaf-joint-'+tag+'-sync-trace.service'
        f['sampler_version']=3
        f['io_schema']=1
        f['guest_clocksource']=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource').read_text().strip()
        f['guest_kernel']=os.uname().release
        f['original_images']={name:json.loads(command(['docker','inspect',f[name]['containers']['app']]))[0]['Image'] for name in ['dolibarr','prestashop']}
        # Retain only relevant public server directives, never environment or
        # application configuration containing credentials. This is a file
        # inventory, not a claim to have dumped Apache's effective config.
        f['backend_keepalive_directives']={name:command(['docker','exec',f[name]['containers']['app'],
            'sh','-c',"grep -hE '^[[:space:]]*(KeepAliveTimeout|KeepAlive|MaxKeepAliveRequests)[[:space:]]' /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/sites-enabled/*.conf || true"]).splitlines()
            for name in ['dolibarr','prestashop']}
        identity=pwd.getpwnam('openwaf');state=root/'state';state.mkdir(mode=0o700);os.chown(state,identity.pw_uid,identity.pw_gid)
        package=Path(f['package']);assert digest(package)==f['package_sha256']
        with tarfile.open(package) as tar:
            for name in ['waf-server','event-collector']:
                path=root/name;path.write_bytes(tar.extractfile('usr/lib/openwaf/'+name).read());path.chmod(0o755)
        assert digest(root/'waf-server')==f['server_sha256']
        if 'collector_sha256' in f:
            assert digest(root/'event-collector')==f['collector_sha256']
        scheme = 'https' if f.get('proxy_tls') else 'http'
        if scheme == 'https':
            assert environment_kind == 'wsl2'
            with os.fdopen(os.open(root/'tls-ext.cnf', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'w') as config:
                config.write('subjectAltName=DNS:erp.joint.test,DNS:shop.joint.test\n'
                             'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n'
                             'keyUsage=critical,digitalSignature,keyEncipherment\n'
                             'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            ca, cert, key = (root/name for name in ('lab-ca.pem', 'proxy.pem', 'proxy.key'))
            command(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','45',
                     '-subj','/CN=Jiro isolated workload CA','-addext','keyUsage=critical,keyCertSign,cRLSign',
                     '-keyout',root/'ca.key','-out',ca])
            command(['openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=erp.joint.test',
                     '-keyout',key,'-out',root/'proxy.csr'])
            command(['openssl','x509','-req','-in',root/'proxy.csr','-CA',ca,'-CAkey',root/'ca.key',
                     '-CAcreateserial','-out',cert,'-days','45','-extfile',root/'tls-ext.cnf'])
            for path in (root/'ca.key',root/'proxy.csr'):
                path.unlink()
            key.chmod(0o400)
            os.chown(key,identity.pw_uid,identity.pw_gid)
            public_key=command(['openssl','x509','-in',cert,'-pubkey','-noout'])
            der=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],
                               input=public_key.encode(),capture_output=True,check=True).stdout
            f['tls_public']=dict(ca=ca.read_text(),spki=base64.b64encode(hashlib.sha256(der).digest()).decode())
        for name in ['admin-token','event-token']:
            (root/name).write_text(secrets.token_hex(32));(root/name).chmod(0o600)
        f['token']=(root/'admin-token').read_text()
        original=docker_file(f['dolibarr']['containers']['app'],'/var/www/html/conf/conf.php')
        (root/'dolibarr-conf.private.php').write_bytes(original);(root/'dolibarr-conf.private.php').chmod(0o600)
        new,n=re.subn(r"^\$dolibarr_main_url_root\s*=.*?;",lambda _:"$dolibarr_main_url_root='"+scheme+"://erp.joint.test:"+str(f['ports']['proxy'])+"';",original.decode(),flags=re.M);assert n==1
        command(['docker','exec','-i',f['dolibarr']['containers']['app'],'php','-r',"file_put_contents('/var/www/html/conf/conf.php',stream_get_contents(STDIN));"],new)
        ps=f['prestashop']['containers']['app'];command(['docker','cp',args.sources/'m4_joint_domains.php',ps+':/tmp/openwaf-joint-domains.php'])
        snapshot=json.loads(command(['docker','exec','-i','-u','www-data',ps,'php','/tmp/openwaf-joint-domains.php'],json.dumps(dict(operation='snapshot'))));save(root/'shop-original.private.json',snapshot)
        command(['docker','exec','-i','-u','www-data',ps,'php','/tmp/openwaf-joint-domains.php'],json.dumps(dict(operation='set',domain='shop.joint.test:'+str(f['ports']['proxy']),https=scheme=='https')))
        policies=[]
        for name,host in [('dolibarr','erp.joint.test'),('prestashop','shop.joint.test')]:
            old=json.loads((Path(f[name]['root'])/'state/policy.json').read_text())['applications'][0]
            old.update(hosts=[host],traffic_controls=dict(max_concurrent=8));policies.append(old)
        save(state/'policy.json',dict(schema_version=2,revision=1,applications=policies));os.chown(state/'policy.json',identity.pw_uid,identity.pw_gid)
        compose_commands={}
        for name,argv,mem in [('collector',f"{root}/event-collector -listen=127.0.0.1:{f['ports']['collector']} -db={state}/collector.db -db-mib=128 -token-file=${{CREDENTIALS_DIRECTORY}}/event-token",192),('gateway',f"{root}/waf-server -config={state}/policy.json -event-db={state}/events.db -event-db-mib=128 -event-rows=10000 -event-export-rows=10000 -event-export-url=http://127.0.0.1:{f['ports']['collector']}/v1/events -event-export-token-file=${{CREDENTIALS_DIRECTORY}}/event-token -admin-token-file=${{CREDENTIALS_DIRECTORY}}/admin-token -listen=127.0.0.1:{f['ports']['proxy']} -admin=127.0.0.1:{f['ports']['admin']} -max-concurrent=16 -max-connections=64 -buffer-mib=64 -request-timeout=30s",512)]:
            if name=='gateway':
                argv=argv.replace('-max-concurrent=16 -max-connections=64',
                                  f"-max-concurrent={resources['max_concurrent']} -max-connections={resources['max_connections']}")
                if scheme == 'https':
                    argv += f' -tls-cert={cert} -tls-key={key} -tls-hostnames=erp.joint.test,shop.joint.test'
            if compose_image:
                compose_commands[name]=(argv,mem)
                continue
            cpu_limit=f'CPUQuota={quota}%\nCPUQuotaPeriodSec=100ms\n' if name=='gateway' and quota else ''
            if name=='gateway' and parallelism:
                cpu_limit+='Environment=GOMAXPROCS='+str(parallelism)+'\n'
            if environment_kind=='wsl2':
                if isolated:
                    cpu_limit+=f'Slice=jiro-isolated-{tag}.slice\nAllowedCPUs=4-6\n'
                else:
                    cpu_limit+='Slice=jiro-m4.slice\n'
            # Type=exec makes start wait for the intended executable. With
            # Type=simple, the environment proof below can observe systemd's
            # child before exec has installed the requested Go parallelism.
            Path('/etc/systemd/system/'+f['units'][name]).write_text(f'[Service]\nType=exec\nUser=openwaf\nGroup=openwaf\nLoadCredential=admin-token:{root}/admin-token\nLoadCredential=event-token:{root}/event-token\nExecStart={argv}\nProtectSystem=strict\nPrivateTmp=yes\nNoNewPrivileges=yes\nReadWritePaths={state}\nMemoryMax={mem}M\nTasksMax=256\n{cpu_limit}')
        save(root/'fixture.private.json',f)
        measurement=dict(cgroups={},units={name:f['units'][name] for name in ['gateway','collector']})
        if compose_image:
            assert Path(compose_image['path'])==args.sources/'compose-image.tar.gz'
            assert digest(Path(compose_image['path']))==compose_image['sha256']
            import owned_compose_business
            f['compose_proof']=owned_compose_business.start(root,f,compose_commands,compose_image,command)
            pids={name:record['pid'] for name,record in f['compose_proof'].items()}
            measurement['pids']=pids
        else:
            command(['systemctl','daemon-reload']);command(['systemctl','start',f['units']['collector'],f['units']['gateway']])
            for name in ['gateway','collector']:
                assert command(['systemctl','show',f['units'][name],'-p','Type','--value'])=='exec'
            pids={name:int(command(['systemctl','show',f['units'][name],'-p','MainPID','--value'])) for name in ['gateway','collector']}
        group=Path(f"/proc/{pids['gateway']}/cgroup").read_text().strip().split('::')[1]
        measurement['gateway_cgroup']='/sys/fs/cgroup'+group
        f['gateway_cpu_control']=dict(quota_percent=quota,cpu_max=Path(measurement['gateway_cgroup']+'/cpu.max').read_text().strip())
        pid=pids['gateway']
        actual=[value for value in Path(f'/proc/{pid}/environ').read_bytes().split(b'\0') if value.startswith(b'GOMAXPROCS=')]
        assert actual==([f'GOMAXPROCS={parallelism}'.encode()] if parallelism else [])
        f['gateway_cpu_control']['gomaxprocs']=parallelism
        assert f['gateway_cpu_control']['cpu_max']==(f'{quota*1000} 100000' if quota else 'max 100000')
        if isolated:
            measurement['isolated_gateway']=True
            for name in ['gateway','collector']:
                group=Path(f"/proc/{pids[name]}/cgroup").read_text().strip().split('::')[1]
                assert group.startswith(f'/jiro.slice/jiro-isolated.slice/jiro-isolated-{tag}.slice/')
                assert Path('/sys/fs/cgroup'+group+'/cpuset.cpus.effective').read_text().strip()=='4-6'
        save(root/'fixture.private.json',f)
        for app in ['dolibarr','prestashop']:
            for kind,container in f[app]['containers'].items():
                pid=int(command(['docker','inspect','--format={{.State.Pid}}',container]));relative=Path(f'/proc/{pid}/cgroup').read_text().strip().split('::')[1]
                measurement['cgroups'][app+'-'+kind]='/sys/fs/cgroup'+relative
                if f.get('lab_environment')=='wsl2':
                    assert relative.startswith(str(owned_lab_environment.ALLOCATION).removeprefix('/sys/fs/cgroup')+'/')
        save(root/'measurement.json',measurement)
        slice_args=['--property=Slice=jiro-m4.slice'] if f.get('lab_environment')=='wsl2' else []
        command(['systemd-run','--collect','--unit='+f['units']['monitor'],'--property=MemoryMax=128M',*slice_args,'/usr/bin/python3',Path(__file__),'monitor','--root',root,'--sources',args.sources])
        if f.get('sync_trace'):
            import sync_trace
            f['sync_trace_start']=sync_trace.start(root,f,command)
            save(root/'fixture.private.json',f)
        print(json.dumps(f));return
    f=json.loads((root/'fixture.private.json').read_text())
    assert owned_lab_environment.environment(f)==environment_kind
    if args.operation in ['io-start','io-stop','io-worker']:
        assert f.get('joint_io_screen') and environment_kind=='wsl2'
        from joint_io_probe import pressure
        unit=f['units']['io']
        if args.operation=='io-start':
            assert not (root/'io-pressure.jsonl').exists() and not (root/'io-pressure.stop').exists()
            command(['systemd-run','--collect','--unit='+unit,'--property=Slice=jiro-m4.slice',
                '--property=MemoryMax=128M','--property=TasksMax=32','--property=RuntimeMaxSec=120',
                '--property=NoNewPrivileges=yes','/usr/bin/python3',Path(__file__),'io-worker',
                '--root',root,'--sources',args.sources])
            print(json.dumps(dict(started=True)));return
        if args.operation=='io-worker':pressure(root,90);return
        (root/'io-pressure.stop').touch()
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            if (root/'io-pressure-result.json').exists():break
            time.sleep(.05)
        assert (root/'io-pressure-result.json').exists(),'pressure worker did not finish'
        command(['systemctl','stop',unit],check=False)
        assert command(['systemctl','is-active',unit],check=False) in ['inactive','failed','unknown']
        result=json.loads((root/'io-pressure-result.json').read_text())
        assert result['completed'] and result['file_verified'] and result['stopped_by']=='request'
        print(json.dumps(dict(result=result,unit_stopped=True)));return
    if args.operation=='spool':
        pid=f['compose_proof']['gateway']['pid'] if f.get('compose_image') else int(command(['systemctl','show',f['units']['gateway'],'-p','MainPID','--value']))
        tmp=Path(f'/proc/{pid}/root/tmp')
        paths=[path for pattern in ['body*','crzmp*'] for path in tmp.glob(pattern) if path.is_file()]
        print(json.dumps(dict(files=len(paths),bytes=sum(p.stat().st_size for p in paths),open_fds=len(list(Path(f'/proc/{pid}/fd').iterdir())))))
    elif args.operation=='monitor':
        os.umask(0o077);m=json.loads((root/'measurement.json').read_text());ticks=os.sysconf('SC_CLK_TCK')
        pids=m.get('pids') or {name:int(command(['systemctl','show',unit,'-p','MainPID','--value'])) for name,unit in m['units'].items()}
        image_key=None
        image_sha=None
        with (root/'resources.jsonl').open('a',buffering=1) as stream:
            # Four-hour ceiling covers extended schedules; cleanup stops sampling earlier.
            for _ in range(14400):
                row=dict(time=time.time(),monotonic=time.monotonic(),cpus=len(os.sched_getaffinity(0)),host_cpus=os.cpu_count(),sampler_version=3,io_schema=1,processes={},containers={})
                if environment_kind=='wsl2':
                    row['allocation']=owned_lab_environment.allocation_sample()
                row['clocksource']=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource').read_text().strip()
                row['monitor_schedstat_ns']=[int(value) for value in Path('/proc/self/schedstat').read_text().split()]
                row['pressure']={name:Path('/proc/pressure/'+name).read_text() for name in ['cpu','io','memory']}
                for name,unit in m['units'].items():
                    try:
                        pid=pids[name]
                        fields=Path(f'/proc/{pid}/stat').read_text().split(')',1)[1].split()
                        status=Path(f'/proc/{pid}/status').read_text()
                        start_ticks=int(fields[19])
                        row['processes'][name]=dict(pid=pid,start_ticks=start_ticks,cpu_seconds=(int(fields[11])+int(fields[12]))/ticks,rss_kib=int(re.search(r'VmRSS:\s+(\d+)',status)[1]))
                        row['processes'][name]['io']=io_sample(f'/proc/{pid}/io')
                        row['processes'][name]['schedstat_ns']=[int(value) for value in Path(f'/proc/{pid}/schedstat').read_text().split()]
                        if name=='gateway':
                            if f.get('sync_trace'):
                                import sync_trace
                                row['processes'][name]['sync_tracer_pid']=sync_trace.tracer_pid(pid)
                            path=Path(f'/proc/{pid}/exe')
                            st=path.stat()
                            key=(pid,start_ticks,st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
                            recomputed=key!=image_key
                            if recomputed:
                                image_sha=digest(path)
                                assert image_sha==f['server_sha256']
                                image_key=key
                            row['processes'][name]['executable']=dict(signature=key,sha256=image_sha,recomputed=recomputed)
                    except (OSError,ValueError):row['processes'][name]=dict(unavailable=True)
                for name,group in m['cgroups'].items():
                    try:
                        path=Path(group);cpu=dict(line.split() for line in (path/'cpu.stat').read_text().splitlines());events=dict(line.split() for line in (path/'memory.events').read_text().splitlines())
                        row['containers'][name]=dict(cpu_seconds=int(cpu['usage_usec'])/1e6,memory_bytes=int((path/'memory.current').read_text()),oom_kill=int(events['oom_kill']))
                    except OSError:row['containers'][name]=dict(unavailable=True)
                row['cgroup_io']={name:io_sample(Path(group)/'io.stat',True) for name,group in m['cgroups'].items()}
                row['gateway_io']=io_sample(Path(m['gateway_cgroup'])/'io.stat',True)
                row['host_cpu_ticks']=[int(x) for x in Path('/proc/stat').read_text().splitlines()[0].split()[1:]];row['host_available_kib']=int(re.search(r'MemAvailable:\s+(\d+)',Path('/proc/meminfo').read_text())[1])
                if 'gateway_cgroup' in m:
                    group=Path(m['gateway_cgroup'])
                    cpu=dict(line.split() for line in (group/'cpu.stat').read_text().splitlines())
                    row['gateway_cpu_control']=dict(cpu_max=(group/'cpu.max').read_text().strip(),
                        usage_usec=int(cpu['usage_usec']),nr_throttled=int(cpu.get('nr_throttled',0)),
                        throttled_usec=int(cpu.get('throttled_usec',0)))
                    if m.get('isolated_gateway'):
                        row['gateway_isolated_cpus']=(group/'cpuset.cpus.effective').read_text().strip()
                if f.get('joint_io_screen') or f.get('business_peak'):
                    from joint_io_probe import observe_status
                    row['storage_observation']=observe_status(f['ports']['admin'],f['token'])
                row['collection_ms']=(time.monotonic()-row['monotonic'])*1000
                stream.write(json.dumps(row)+'\n')
                time.sleep(max(0,row['monotonic']+1-time.monotonic()))
    elif args.operation=='files':
        app=f['dolibarr']['containers']['app'];command(['docker','cp',args.sources/'m4_joint_files.php',app+':/tmp/openwaf-joint-files.php'])
        output=command(['docker','exec','-i','-u','www-data',app,'php','/tmp/openwaf-joint-files.php'],__import__('sys').stdin.read())
        print(output.split('OPENWAF_FILES:')[1])
    elif args.operation=='capture':
        if f.get('joint_io_screen') and (root/'io-pressure.jsonl').exists() and not (root/'io-pressure-result.json').exists():
            (root/'io-pressure.stop').touch()
            deadline=time.monotonic()+5
            while time.monotonic()<deadline and not (root/'io-pressure-result.json').exists():time.sleep(.05)
            command(['systemctl','stop',f['units']['io']],check=False)
        traced=None
        if f.get('sync_trace_start'):
            import sync_trace
            traced=sync_trace.stop(root,f,command)
        if f.get('compose_image'):
            from owned_compose_business import compose
            command(['systemctl','stop',f['units']['monitor']])
            compose(root,command,'stop','gateway','collector')
        else:
            command(['systemctl','stop',f['units']['monitor'],f['units']['gateway'],f['units']['collector']])
        for name in ['events.db','collector.db']:require_cold_database(root/'state'/name)
        archive=root/'databases.tar';assert not archive.exists()
        with tarfile.open(archive,'w') as tar:
            for name in ['events.db','collector.db']:tar.add(root/'state'/name,arcname=name)
        identity=pwd.getpwnam('qualifier')
        for path in [archive,root/'resources.jsonl']:path.chmod(0o600);os.chown(path,identity.pw_uid,identity.pw_gid)
        capture=dict(sha256=digest(archive),resources_sha256=digest(root/'resources.jsonl'))
        if traced is not None:
            capture['sync_trace']=traced
            for name in traced['files']:
                path=root/name;path.chmod(0o600);os.chown(path,identity.pw_uid,identity.pw_gid)
        if f.get('joint_io_screen'):
            for name in ['io-pressure.jsonl','io-pressure-result.json']:
                path=root/name
                if path.exists():
                    assert path.stat().st_size<=256<<10
                    path.chmod(0o600);os.chown(path,identity.pw_uid,identity.pw_gid)
                    capture[name]=digest(path)
        print(json.dumps(capture))
    else:
        for unit in f.get('units',{}).values():command(['systemctl','stop',unit],check=False)
        if f.get('compose_image') and (root/'business-compose.json').exists():
            from owned_compose_business import compose
            compose(root,command,'down')
            assert not compose(root,command,'ps','--all','--quiet')
        restored=restore(root,f)
        if f.get('compose_image'):
            restored['compose_removed']=True
        for app in ['dolibarr','prestashop']:
            for unit in f[app]['units'].values():command(['systemctl','stop',unit],check=False)
            command(['docker','stop',*f[app]['containers'].values()])
        save(root/'cleanup.json',restored);print(json.dumps(restored))


if __name__=='__main__':main()
