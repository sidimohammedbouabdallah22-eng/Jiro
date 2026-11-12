"""CPU and offline-browser probes with Jiro and application containers stopped."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--seconds',type=int,default=15)
    parser.add_argument('--browser-launches',type=int,default=10)
    args=parser.parse_args()
    assert 1<=args.seconds<=120 and 0<=args.browser_launches<=30
    assert os.geteuid()==0 and re.fullmatch(r'/var/lib/owaf-platform-[a-f0-9]{8}',str(args.root))
    assert args.root.resolve()==args.root
    assert subprocess.check_output(['systemd-detect-virt','--vm'],text=True).strip()=='oracle'
    os.umask(0o077);args.root.mkdir(mode=0o700)
    subprocess.run(['systemctl','stop','openwaf.service'],check=True,timeout=30)
    assert subprocess.run(['pgrep','-x','waf-server'],stdout=subprocess.DEVNULL).returncode==1
    assert not subprocess.check_output(['docker','ps','-q'],text=True,timeout=15).strip()
    report=dict(waf_stopped=True,running_containers=0,kernel=platform.release(),cpus=os.cpu_count(),platform_stability_qualified=False)
    (args.root/'preconditions.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(preconditions=report)),flush=True)
    payload=b'owned CPU-only platform probe\0'*(1<<15)
    started=time.monotonic();iterations=0;next_sample=started
    while time.monotonic()-started<args.seconds:
        hashlib.sha256(payload).digest();iterations+=1
        if time.monotonic()>=next_sample:
            print(json.dumps(dict(cpu_elapsed_seconds=time.monotonic()-started,iterations=iterations)),flush=True)
            next_sample+=1
    report['cpu']=dict(seconds=time.monotonic()-started,iterations=iterations)
    if args.browser_launches:
        runtime=Path('/opt/jiro-identity-browser');facts=json.loads((runtime/'runtime.json').read_text())
        node=runtime/('node-'+facts['node_version']+'-linux-x64/bin/node')
        command=['runuser','-u','qualifier','--','env','PLAYWRIGHT_BROWSERS_PATH='+str(runtime/'browsers'),str(node),str(Path(__file__).with_name('offline-browser-probe.cjs')),str(args.browser_launches)]
        result=subprocess.run(command,capture_output=True,text=True,timeout=180)
        (args.root/'browser.private.log').write_text(result.stdout+result.stderr)
        print(result.stdout,end='',flush=True)
        assert result.returncode==0
        report['browser']=json.loads(result.stdout.splitlines()[-1])['browser']
    report['completed']=True
    (args.root/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=report)),flush=True)


if __name__=='__main__':
    if not __debug__:raise RuntimeError('diagnostic requires assertions')
    main()
