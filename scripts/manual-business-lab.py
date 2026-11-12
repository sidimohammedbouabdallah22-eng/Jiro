"""Local operator lab using an isolated WAF state and retained business recovery copies."""
import argparse
import ctypes
import hashlib
import html
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import uuid

from wsl_fair_lab import acquire_lease

REPO=Path(__file__).resolve().parents[1]
POINTER=REPO/'artifacts/manual-lab-current.json'


def process_stamp(pid):
    if os.name!='nt' or not isinstance(pid,int) or pid<=0:return None
    from ctypes import wintypes
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
    kernel.OpenProcess.restype=wintypes.HANDLE
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    kernel.GetExitCodeProcess.argtypes=[wintypes.HANDLE,ctypes.POINTER(wintypes.DWORD)]
    kernel.GetProcessTimes.argtypes=[wintypes.HANDLE,*([ctypes.POINTER(wintypes.FILETIME)]*4)]
    handle=kernel.OpenProcess(0x1000,False,pid)
    if not handle:return None
    try:
        code=wintypes.DWORD()
        if not kernel.GetExitCodeProcess(handle,ctypes.byref(code)) or code.value!=259:return None
        times=[wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle,*[ctypes.byref(item) for item in times]):return None
        return times[0].dwHighDateTime<<32|times[0].dwLowDateTime
    finally:kernel.CloseHandle(handle)


def is_active(session):
    for role in ['controller','gateway']:
        stamp=process_stamp(session.get(role+'_pid'))
        if stamp is not None and (session.get(role+'_stamp') is None or stamp==session[role+'_stamp']):return True
    return False


def save(path,data):
    temporary=path.with_suffix('.next')
    temporary.write_text(json.dumps(data,indent=2),encoding='utf-8')
    temporary.replace(path)


def session_path(value):
    path=Path(value).resolve(strict=True)
    if path.parent != (REPO/'artifacts').resolve() or not re.fullmatch(r'manual-lab-[a-f0-9]{8}',path.name):
        raise ValueError('invalid manual session directory')
    return path


def api(session,path,data=None):
    connection=http.client.HTTPConnection('127.0.0.1',session['admin_port'],timeout=5)
    try:
        connection.request('GET' if data is None else 'POST','/api/v1/'+path,
            body=None if data is None else json.dumps(data),headers={'Authorization':'Bearer '+Path(session['token_file']).read_text(),
                'Content-Type':'application/json'})
        response=connection.getresponse()
        if response.status!=200:raise RuntimeError('console API unavailable')
        return json.loads(response.read())
    finally:connection.close()


def request(session,host,path='/'):
    connection=http.client.HTTPConnection('127.0.0.1',session['proxy_port'],timeout=30)
    try:
        connection.request('GET',path,headers={'Host':host+':'+str(session['proxy_port'])})
        response=connection.getresponse();response.read(4<<20)
        return response.status
    finally:connection.close()


def browser_arguments(session):
    return ['--user-data-dir='+str(Path(session['directory'])/'browser-profile'),
        '--no-first-run','--no-default-browser-check','--disable-background-networking',
        '--disable-sync','--no-proxy-server',
        '--host-resolver-rules=MAP 127.0.0.1 127.0.0.1, MAP localhost 127.0.0.1, MAP erp.joint.test 127.0.0.1, MAP shop.joint.test 127.0.0.1, MAP * ~NOTFOUND',
        '--new-window',Path(session['access_file']).as_uri()]


def open_browser(session):
    candidates=[Path(os.environ.get('PROGRAMFILES','C:/Program Files'))/'Google/Chrome/Application/chrome.exe',
        Path(os.environ.get('PROGRAMFILES(X86)','C:/Program Files (x86)'))/'Microsoft/Edge/Application/msedge.exe']
    browser=next((path for path in candidates if path.is_file()),None)
    if browser is None:raise RuntimeError('Chrome or Edge is required for the isolated lab browser')
    subprocess.Popen([str(browser),*browser_arguments(session)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def access_page(session,fixture):
    def esc(value):return html.escape(str(value),quote=True)
    rows=[('Security console',session['console_url'],'Administrator token',Path(session['token_file']).read_text()),
        ('Dolibarr',session['erp_url'],'lab-admin',fixture['dolibarr']['password']),
        ('PrestaShop administration',session['shop_url']+'/admin-dev/','qualification@example.invalid',fixture['prestashop']['password'])]
    cards=[]
    for index,(title,url,username,password) in enumerate(rows):
        cards.append(f'<article><h2>{esc(title)}</h2><a href="{esc(url)}" target="_blank">Open {esc(title)} â†’</a>'
            f'<p>{esc(username)}</p><input id="secret{index}" type="password" readonly value="{esc(password)}"> '
            f'<button onclick="navigator.clipboard.writeText(document.getElementById(\'secret{index}\').value)">Copy credential</button></article>')
    return '''<!doctype html><meta charset="utf-8"><title>Jiro Â· Manual lab</title>
<style>body{font:16px system-ui;background:#0c1424;color:#e5edf8;max-width:1000px;margin:60px auto;padding:24px}h1{font-size:40px}p{color:#aebdd0}article{background:#142239;padding:24px;margin:16px 0;border:1px solid #2d4262;border-radius:16px}a{color:#53dfbd}input,button{padding:12px;border-radius:8px;border:1px solid #395272;background:#0c1424;color:#edf6ff}input{width:55%}button{cursor:pointer}small{color:#aebdd0}</style>
<small>JIRO Â· LOCAL OPERATOR LAB</small><h1>Your manual testing workspace</h1>
<p>Use this dedicated browser window. Its lab names resolve locally without changing Windows DNS.</p>
'''+''.join(cards)+f'''<article><h2>Storefront and first tests</h2><p><a href="{esc(session['shop_url'])}" target="_blank">Open the storefront</a></p>
<p><a href="{esc((Path(session['directory'])/'sample-upload.csv').as_uri())}" download>Download a small benign CSV for upload testing</a>.</p>
<p>Open the console and copy its administrator token above. Inspect applications, rules, events and configuration history.
Then follow <a href="{esc((REPO/'docs/MANUAL-TESTING.md').as_uri())}">the manual testing checklist</a>.</p>
<p>Both business applications are retained recovery copies. Automated benchmark source databases stay untouched.
Console configuration and events persist in this session directory when you stop and resume.</p>
<p>This lab uses local HTTP and is for functional testing. It does not qualify production TLS or capacity.</p>
<p>Automatic shutdown after {session['minutes']} minutes. Stop early with <code>python scripts/manual-business-lab.py stop</code>.</p></article>'''


def start(args):
    if os.name!='nt':raise RuntimeError('this launcher requires Windows and the owned WSL fixture')
    if POINTER.exists():
        old=json.loads(POINTER.read_text());directory=session_path(old['directory']);session=json.loads((directory/'session.json').read_text())
        if session['status'] in ['starting','ready','stopping']:
            if is_active(session):raise RuntimeError('manual session is already active; use status, open or stop')
            session['status']='interrupted'
        if not args.new_session:
            session.update(status='starting',minutes=args.minutes)
            (directory/'STOP.request').unlink(missing_ok=True)
            save(directory/'session.json',session)
            return launch(session,args.open_browser)
    if not all([args.donor_report,args.server,args.wsl_fixture]):
        raise ValueError('first creation requires --donor-report, --wsl-fixture and --server')
    donor=args.donor_report.resolve(strict=True)
    if donor.parent.parent != REPO/'artifacts' or not re.fullmatch(r'm4-business-recovery-[a-f0-9]{8}',donor.parent.name):
        raise ValueError('requires an owned completed business recovery report')
    report=json.loads(donor.read_text())
    if not (report['passed'] and report['completed'] and report['lab_stopped']):raise ValueError('donor recovery did not pass')
    fixture=json.loads((donor.parent/'fixture.private.json').read_text())
    directory=REPO/'artifacts'/('manual-lab-'+uuid.uuid4().hex[:8]);directory.mkdir()
    spec=importlib.util.spec_from_file_location('permissions',REPO/'scripts/qualify-applications.py')
    permissions=importlib.util.module_from_spec(spec);spec.loader.exec_module(permissions);permissions.restrict_artifacts(directory)
    token=directory/'admin-token';token.write_text(secrets.token_hex(32));token.chmod(0o600)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));admin_port=listener.getsockname()[1]
    proxy=fixture['ports']['proxy']
    policy=dict(report['checkpoint_policy'],revision=1)
    save(directory/'policy.json',policy);save(directory/'initial-policy.json',policy)
    (directory/'sample-upload.csv').write_text('item,quantity,price\n'+''.join(f'manual-item-{i},1,12.50\n' for i in range(1024)))
    server=args.server.resolve(strict=True)
    session=dict(schema=1,directory=str(directory),status='starting',minutes=args.minutes,
        server=str(server),server_sha256=hashlib.sha256(server.read_bytes()).hexdigest(),
        donor_report=str(donor),donor_report_sha256=hashlib.sha256(donor.read_bytes()).hexdigest(),
        wsl_fixture=str(args.wsl_fixture.resolve(strict=True)),token_file=str(token),admin_port=admin_port,proxy_port=proxy,
        console_url=f'http://127.0.0.1:{admin_port}',erp_url=f'http://erp.joint.test:{proxy}',shop_url=f'http://shop.joint.test:{proxy}',
        access_file=str(directory/'START-HERE.private.html'),scope='manual functional testing; isolated WAF state and business recovery copies',
        controller_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        guest_source_sha256=hashlib.sha256((REPO/'scripts/m4_manual_guest.py').read_bytes()).hexdigest())
    Path(session['access_file']).write_text(access_page(session,fixture),encoding='utf-8')
    save(directory/'session.json',session);save(POINTER,dict(directory=str(directory)))
    launch(session,args.open_browser)


def launch(session,show):
    directory=session_path(session['directory'])
    for role,name in [('controller','manual-business-lab.py'),('guest','m4_manual_guest.py')]:
        data=(REPO/'scripts'/name).read_bytes();digest=hashlib.sha256(data).hexdigest()
        session[role+'_source_sha256']=digest
        (directory/(role+'-source-'+digest[:12]+'.py')).write_bytes(data)
    save(directory/'session.json',session)
    with (directory/'controller.private.log').open('a') as log:
        child=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'serve','--session',str(directory)],
            stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW)
    session.update(controller_pid=child.pid,controller_stamp=process_stamp(child.pid))
    save(directory/'session.json',session)
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        current=json.loads((directory/'session.json').read_text())
        if current['status']=='ready':
            if show:open_browser(current)
            print(json.dumps({key:current[key] for key in ['status','directory','console_url','erp_url','shop_url','access_file']},indent=2));return
        if current['status'] in ['failed','stopped']:raise RuntimeError('manual lab did not start; inspect protected controller log')
        time.sleep(1)
    raise RuntimeError('manual startup deadline exceeded; inspect status before restarting')


def serve(args):
    directory=session_path(args.session);session=json.loads((directory/'session.json').read_text())
    manifest_path=Path(session['wsl_fixture']).resolve(strict=True)
    if (manifest_path.name!='fixture.private.json' or manifest_path.parent.parent!=(REPO/'artifacts').resolve() or
            not re.fullmatch(r'm4-wsl-qualification-[0-9]{8}',manifest_path.parent.name)):
        raise ValueError('unexpected owned WSL fixture')
    manifest=json.loads(manifest_path.read_text());distribution=manifest['distribution']
    if distribution!='Jiro-M4-'+manifest_path.parent.name.removeprefix('m4-wsl-qualification-') or not re.fullmatch(r'[a-f0-9]{32}',manifest['lab_id']):
        raise ValueError('WSL fixture identity differs')
    lease=None
    gateway=None;keeper=None;guest_started=False
    tag=directory.name.rsplit('-',1)[1];remote='/tmp/jiro-manual-'+tag+'.py';guestroot='/var/lib/owaf-manual-'+tag
    donor=Path(session['donor_report']);donorroot='/var/lib/owaf-joint-'+donor.parent.name.rsplit('-',1)[1]
    def wsl(argv,**kwargs):
        return subprocess.run(['wsl','-d',distribution,'-u','root','--exec',*argv],capture_output=True,text=True,check=True,timeout=180,**kwargs)
    def guest(action):
        return json.loads(wsl(['python3',remote,action,'--root',guestroot,'--donor',donorroot,'--lab-id',manifest['lab_id']]).stdout)
    try:
        lease=acquire_lease(manifest_path.parent/'qualification.lock')
        marker=json.loads(wsl(['cat','/etc/jiro-m4-owned-lab.json']).stdout)
        if marker!=dict(lab_id=manifest['lab_id'],scope='owned-jiro-m4-lab'):raise ValueError('WSL ownership differs')
        keeper=subprocess.Popen(['wsl','-d',distribution,'-u','root','--exec','sleep',str(session['minutes']*60+600)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        code="import sys;from pathlib import Path;Path(sys.argv[1]).write_text(sys.stdin.read())"
        wsl(['python3','-c',code,remote],input=(REPO/'scripts/m4_manual_guest.py').read_text())
        guest_started=True;session['backends']=guest('start')
        if hashlib.sha256(Path(session['server']).read_bytes()).hexdigest()!=session['server_sha256']:raise ValueError('manual executable changed')
        with (directory/'gateway.private.log').open('a') as log:
            gateway=subprocess.Popen([session['server'],'-config',str(directory/'policy.json'),'-event-db',str(directory/'events.db'),
                '-event-db-mib','64','-event-rows','10000','-admin-token-file',session['token_file'],
                '-admin','127.0.0.1:'+str(session['admin_port']),'-listen','127.0.0.1:'+str(session['proxy_port'])],
                stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW,cwd=REPO)
        for _ in range(90):
            if gateway.poll() is not None:raise RuntimeError('manual gateway exited')
            try:
                if api(session,'health')['healthy'] and all(request(session,host) in [200,301,302,303] for host in ['erp.joint.test','shop.joint.test']):break
            except (OSError,ValueError,RuntimeError):pass
            time.sleep(1)
        else:raise RuntimeError('manual services did not become healthy')
        session.update(status='ready',controller_pid=os.getpid(),controller_stamp=process_stamp(os.getpid()),
            gateway_pid=gateway.pid,gateway_stamp=process_stamp(gateway.pid))
        save(directory/'session.json',session)
        deadline=time.monotonic()+session['minutes']*60
        while time.monotonic()<deadline and not (directory/'STOP.request').exists():
            if gateway.poll() is not None:raise RuntimeError('manual gateway exited')
            time.sleep(1)
        session['status']='stopped'
    except Exception as error:
        session.update(status='failed',error=type(error).__name__)
        import traceback;traceback.print_exc()
    finally:
        if gateway and gateway.poll() is None:
            gateway.terminate();gateway.wait(timeout=30)
        if guest_started:
            try:session['backend_cleanup']=guest('stop')
            except Exception as error:session.update(status='failed',cleanup_error=type(error).__name__)
        if keeper:
            try:
                wsl(['systemctl','stop','docker.socket','docker.service','containerd.service'])
                subprocess.run(['wsl','--terminate',distribution],capture_output=True,check=True,timeout=60)
                keeper.wait(timeout=30)
            except Exception as error:session.update(status='failed',shutdown_error=type(error).__name__)
        save(directory/'session.json',session)
        if lease:lease.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['start','serve','status','stop','open'])
    parser.add_argument('--donor-report',type=Path);parser.add_argument('--wsl-fixture',type=Path)
    parser.add_argument('--server',type=Path);parser.add_argument('--session',type=Path)
    parser.add_argument('--minutes',type=int,default=120);parser.add_argument('--new-session',action='store_true');parser.add_argument('--open-browser',action='store_true')
    args=parser.parse_args()
    if not 5<=args.minutes<=240:raise ValueError('manual duration must be 5â€“240 minutes')
    if args.action=='start':
        lock=acquire_lease(REPO/'artifacts/manual-control.lock')
        try:return start(args)
        finally:lock.close()
    if args.action=='serve':return serve(args)
    directory=session_path(json.loads(POINTER.read_text())['directory']);session=json.loads((directory/'session.json').read_text())
    if args.action=='stop':(directory/'STOP.request').write_text('operator requested stop\n');print('Stop requested; configuration and events are retained.')
    elif args.action=='open':open_browser(session)
    else:print(json.dumps({key:session.get(key) for key in ['status','directory','console_url','erp_url','shop_url','access_file','error']},indent=2))


if __name__=='__main__':main()
