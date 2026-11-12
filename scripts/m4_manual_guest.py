"""Start only retained recovery copies for the owned local manual-testing lab."""
import argparse
import json
import http.client
import os
from pathlib import Path
import re
import subprocess
import time


def command(args, check=True):
    return subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=180,check=check)


def cohort(root, fixture, restored):
    if not re.fullmatch(r'/var/lib/owaf-joint-[a-f0-9]{8}',str(root)):
        raise ValueError('invalid recovery root')
    label='owaf-recovery-'+root.name.rsplit('-',1)[1]
    result={}
    for app in ['dolibarr','prestashop']:
        names={kind:label+'-'+app+'-'+kind for kind in ['db','app']}
        if restored['applications'][app]['containers'] != names:
            raise ValueError('unexpected recovery cohort')
        if set(names.values()) & set(fixture[app]['containers'].values()):
            raise ValueError('manual testing must use copies')
        result[app]=names
    return label,result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['start','stop'])
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--donor',type=Path,required=True)
    parser.add_argument('--lab-id',required=True)
    args=parser.parse_args()
    if os.geteuid()!=0 or not re.fullmatch(r'/var/lib/owaf-manual-[a-f0-9]{8}',str(args.root)):
        raise ValueError('owned manual root required')
    marker=json.loads(Path('/etc/jiro-m4-owned-lab.json').read_text())
    if marker != dict(lab_id=args.lab_id,scope='owned-jiro-m4-lab'):
        raise ValueError('owned WSL marker differs')
    fixture=json.loads((args.donor/'fixture.private.json').read_text())
    restored=json.loads((args.donor/'business-restoration.json').read_text())
    label,names=cohort(args.donor,fixture,restored)
    tag=args.root.name.rsplit('-',1)[1]
    units={app:'owaf-manual-'+tag+'-'+app+'.service' for app in names}
    if args.action=='stop':
        if not (args.root/'ownership.json').exists():
            print(json.dumps(dict(stopped=True,activation_not_started=True)))
            return
        for unit in units.values():command(['systemctl','stop',unit],False)
        for app in names:
            for name in names[app].values():
                info=json.loads(command(['docker','inspect',name]).stdout)[0]
                if info['Config']['Labels'].get('jiro.recovery') != label:
                    raise ValueError('container ownership differs')
                command(['docker','stop',name])
        print(json.dumps(dict(stopped=True)))
        return
    args.root.mkdir(mode=0o700,exist_ok=True)
    command(['systemctl','start','docker.service'])
    if command(['docker','ps','-q']).stdout.strip():
        raise ValueError('another container workload is running in the owned lab')
    source_mounts=set()
    for app in names:
        for name in fixture[app]['containers'].values():
            info=json.loads(command(['docker','inspect',name]).stdout)[0]
            source_mounts.update(mount['Source'] for mount in info['Mounts'] if mount.get('Source'))
    (args.root/'ownership.json').write_text(json.dumps(dict(label=label,units=units,containers=names)))
    for app in names:
        for name in names[app].values():
            info=json.loads(command(['docker','inspect',name]).stdout)[0]
            if info['Config']['Labels'].get('jiro.recovery')!=label or info['HostConfig']['PortBindings']:
                raise ValueError('unexpected container ownership or published ports')
            if source_mounts & {mount['Source'] for mount in info['Mounts'] if mount.get('Source')}:
                raise ValueError('manual copy shares a benchmark source mount')
            if set(info['NetworkSettings']['Networks']) != {label+'-'+app+'-net'}:
                raise ValueError('manual copy has an unexpected network')
            for network in info['NetworkSettings']['Networks']:
                if not json.loads(command(['docker','network','inspect',network]).stdout)[0]['Internal']:
                    raise ValueError('application network is not private')
        command(['docker','start',names[app]['db'],names[app]['app']])
        info=json.loads(command(['docker','inspect',names[app]['app']]).stdout)[0]
        address=next(iter(info['NetworkSettings']['Networks'].values()))['IPAddress']
        command(['systemd-run','--collect','--unit='+units[app],
            '--property=DynamicUser=yes','--property=Slice=jiro-m4.slice',
            '/usr/bin/socat',f"TCP-LISTEN:{fixture[app]['ports']['app']},bind=127.0.0.1,reuseaddr,fork,max-children=32",
            'TCP:'+address+':80'])
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            connection=http.client.HTTPConnection('127.0.0.1',fixture[app]['ports']['app'],timeout=5)
            try:
                connection.request('GET','/',headers={'Host':('erp' if app=='dolibarr' else 'shop')+'.joint.test:'+str(fixture['ports']['proxy'])})
                response=connection.getresponse();response.read(1<<20)
                if response.status in [200,301,302,303]:break
            except OSError:pass
            finally:connection.close()
            time.sleep(.5)
        else:raise RuntimeError('manual business application readiness deadline exceeded')
    (args.root/'ownership.json').write_text(json.dumps(dict(label=label,units=units,containers=names)))
    print(json.dumps(dict(started=True,uses_recovery_copies=True,source_containers_untouched=True,source_mounts_disjoint=True)))


if __name__=='__main__':
    main()
