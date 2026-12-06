"""Full browser assets, authenticated sessions and shared-IP uploads in the owned M4 Linux lab."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re
import shlex
import ssl
import subprocess
import threading
import time
from urllib.parse import urlsplit

from browser_proxy import BrowserProxy
from joint_fair_lab import FairLab
from joint_business_lab import resources, sha
from joint_upload_data import upload_content


spec = importlib.util.spec_from_file_location('fair', Path(__file__).with_name('qualify-joint-fairness.py'))
fair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fair)


def endurance_schedule(abuse_seconds, shared_seconds=0, extended=False):
    if abuse_seconds==0:
        if shared_seconds or extended: raise ValueError('endurance_duration_required')
        return None
    maximum=1800 if extended else 300
    shared=shared_seconds or abuse_seconds
    for value,limit in [(abuse_seconds,maximum),(shared,3600 if extended else 300)]:
        if type(value) is not int or not 60<=value<=limit or value%60:
            raise ValueError('unsupported_endurance_duration')
    return dict(schema=1,extended=extended,baseline_seconds=60,
        external_seconds=abuse_seconds,shared_seconds=shared)


def joint_io_protocol(abuse_seconds,shared_seconds,extended,wsl):
    if abuse_seconds!=60 or type(abuse_seconds) is not int or shared_seconds or extended or not wsl:
        raise ValueError('joint_io_requires_owned_wsl_and_60_second_phases')
    return dict(schema=1,seconds=60,profiles=['nat-baseline','nat-joint-reference','nat-joint-io','nat-joint-recovery'],
                pressure_write_mib=1,pressure_file_mib=16,pressure_interval_seconds=.25,pressure_ceiling_seconds=90)


def diagnostic_mark(lab):
    before=time.time();guest=lab.guest('mark');after=time.time()
    assert 0<=after-before<=2 and before-.25<=guest['time']<=after+.25,'host/guest clock anchor invalid'
    return guest,dict(before=before,after=after)


def browser_deadline(seconds):
    return max(900,seconds+120)


def application_seed(lab, app, payload):
    container = lab.fixture[app]['containers']['app']
    target = '/tmp/openwaf-browser-seed.php'
    lab.run([*lab.ssh, shlex.join(['sudo','docker','cp',lab.remote+'/m4_browser_seed.php',container+':'+target])])
    output = lab.run([*lab.ssh, shlex.join(['sudo','docker','exec','-i','-u','www-data',container,'php',target])],
                     json.dumps(dict(payload,app=app))).stdout
    return json.loads(output.split('OPENWAF_BROWSER_SEED:')[1])


def phase(lab, proxies, name, controls, shared, waves, sequential=False,
          targets=(), seconds=0, attack_lane='attacker', business_rate=0, user_mix=None,
          browser_interval=15000):
    config = lab.admin('config')
    for app in config['applications']:
        app['traffic_controls'] = dict(controls)
        reservation = lab.report.get('body_reservations',{}).get(app['application_id'])
        if reservation:
            app['traffic_controls']['client_body_reservation'] = reservation
        if business_rate or user_mix:
            rules = app['policy'].setdefault('path_access_rules', [])
            marker = dict(id='peak-marker', match='exact', path='/jiro-peak-marker',
                          method='GET', action='deny_log')
            if marker not in rules:
                rules.append(marker)
    lab.admin('config/apply', dict(config=config,reason='Owned M4 browser and shared-NAT qualification'))
    applied = lab.admin('config')
    for proxy in proxies:
        proxy.profile = name
    before = lab.drain()
    if lab.report.get('joint_io_screen'):begin,host_begin=diagnostic_mark(lab)
    else:begin=lab.guest('mark')
    if name=='nat-joint-io':
        assert lab.report.get('joint_io_screen')
        assert lab.guest('io-start')['started']
    first = len(lab.records)
    lab.report['active_phase'] = dict(name=name,policy=applied,guest_begin=begin,
                                     targets=list(targets),seconds=seconds,attack_lane=attack_lane)
    lab.save()
    private = dict(lab.browser_fixture, profile=name, sharedNat=shared, waves=waves,
                   sequential=sequential, uploads=True, intervalMs=browser_interval)
    private_path = lab.out/(name+'.private.json')
    result_path = lab.out/(name+'-browser.json')
    private_path.write_text(json.dumps(private))
    source = lab.repo/'tools/application-check/browser-nat.cjs'
    assert sha(source.read_bytes()) == lab.report['browser_source_sha256']
    started = time.monotonic()
    stop = threading.Event()
    errors = []
    heavy = fair.abuse.body_bytes(900 << 10,'unicode') if targets else b''
    product = urlsplit(lab.fixture['prestashop']['routes']['product']).path

    def burner(app, worker):
        lab.timing.lane = attack_lane
        lab.timing.role = 'abuse'
        stop.wait(worker/4)
        index = 0
        while not stop.is_set() and time.monotonic() < started+seconds:
            due = time.monotonic()
            lab.timing.due = time.perf_counter()
            lab.timing.sequence = app+'-burn-'+str(worker)+'-'+str(index)
            headers = {'X-Forwarded-For':'198.51.100.'+str(1+(index+worker)%250)}
            if app == 'dolibarr':
                headers['DOLAPIKEY'] = lab.fixture[app]['api_key']
            def valid(code, body):
                return fair.refused(code,body) or (fair.abuse.missing_name(code,body) if app == 'dolibarr'
                    else code == 200 and b'OpenWAF Qualification Product' in body)
            try:
                lab.send(app,name,'POST','/api/index.php/thirdparties' if app == 'dolibarr' else product,
                         heavy,headers,valid)
            except Exception as error:
                errors.append(type(error).__name__)
            index += 1
            stop.wait(max(0,1-(time.monotonic()-due)))

    threads = [threading.Thread(target=burner,args=(app,worker),daemon=True)
               for app in targets for worker in range(4)]
    if business_rate:
        from peak_business import business_workers
        threads += business_workers(lab, stop, started + seconds, business_rate, errors)
    if user_mix:
        from business_user_load import phase_workers
        threads += phase_workers(lab, stop, name, *user_mix, seconds, shared, errors)
    if lab.fixture.get('proxy_tls'):
        from business_user_load import business_writes
        threads.append(threading.Thread(target=business_writes, args=(lab,stop,name,seconds,errors),daemon=True))
    for thread in threads:
        thread.start()
    try:
        environment = None
        if lab.fixture.get('proxy_tls'):
            import os
            environment = dict(os.environ, NODE_EXTRA_CA_CERTS=str(lab.out/'proxy-ca.pem'))
        process = subprocess.run(['node',str(source),str(private_path),str(result_path)],
                                 capture_output=True,text=True,timeout=browser_deadline(seconds),env=environment)
        browser_seconds = time.monotonic()-started
        time.sleep(max(0,seconds-browser_seconds))
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=90)
            assert not thread.is_alive(), 'abuse request did not finish'
    (lab.out/(name+'-runner.log')).write_text(process.stdout+process.stderr)
    assert sha(source.read_bytes()) == lab.report['browser_source_sha256']
    for proxy in proxies:
        proxy.wait_idle()
        assert proxy.saturated == 0, 'measurement proxy exhausted its own capacity'
    active_seconds = time.monotonic()-started
    observation_seconds = max(30,seconds)
    browser = json.loads(result_path.read_text())
    flows = browser['initial_uploads'] + [upload for wave in browser['waves']
              for session in wave['sessions'] for upload in session['uploads']]
    lab.files.extend(flows)
    (lab.out/'files.json').write_text(json.dumps(lab.files))
    assert process.returncode == 0, 'browser harness failed, inspect retained private evidence'
    time.sleep(max(0,observation_seconds-active_seconds))
    io_result=lab.guest('io-stop') if name=='nat-joint-io' else None
    after = lab.drain()
    if lab.report.get('joint_io_screen'):end,host_end=diagnostic_mark(lab)
    else:end=lab.guest('mark')
    rows = lab.records[first:]
    raw = lab.run([*lab.ssh,'sudo cat '+lab.root+'/resources.jsonl']).stdout
    measured = None
    try:
        measured = resources(raw,begin,end,lab.vcpus)
    except AssertionError:
        if not seconds:
            raise
    facts = dict(name=name,shared_nat=shared,waves=waves,sequential=sequential,
                 policy=applied,before=before,after=after,guest_begin=begin,guest_end=end,
                 requests=len(rows),statuses=dict(Counter(str(row['status']) for row in rows)),
                 browser_passed=browser['passed'],browser_result=result_path.name,
                 browser_result_sha256=sha(result_path.read_bytes()),resources=measured,
                 active_work_seconds=active_seconds,minimum_observation_seconds=30,
                 elapsed_seconds=time.monotonic()-started,
                 proxy_errors=sum('error' in row for row in rows),
                 blocked_external=[row for proxy in proxies for row in proxy.blocked if row['profile']==name])
    if lab.report.get('joint_io_screen'):
        facts.update(host_clock_begin=host_begin,host_clock_end=host_end)
        if io_result is not None:facts['io_pressure']=io_result
    publication_path=Path(str(result_path)+'.publication.json')
    publication_raw=publication_path.read_bytes(); assert len(publication_raw)<=65536
    publication=json.loads(publication_raw)
    assert publication['schema']==1 and publication['profile']==name
    assert publication['report_sha256']==facts['browser_result_sha256']
    facts.update(browser_publication_file=publication_path.name,
                 browser_publication_sha256=sha(publication_raw))
    if seconds:
        abuse_rows = [row for row in rows if row['role'] == 'abuse']
        browser_rows = [row for row in rows if row['role'] == 'browser']
        navigations = [n['elapsed_ms'] for w in browser['waves'] for s in w['sessions'] for n in s['navigations']]
        latency = dict(navigation_p95_ms=fair.p95(navigations),
                       wave_p95_ms=fair.p95([w['elapsed_ms'] for w in browser['waves']]),
                       file_p95_ms=fair.p95([f['elapsed_ms'] for f in flows]))
        windows = []
        for offset in range(0,seconds,60):
            window_begin = dict(monotonic=begin['monotonic']+offset)
            window_end = dict(monotonic=begin['monotonic']+min(seconds,offset+60))
            sample = None
            try:
                sample = resources(raw,window_begin,window_end,lab.vcpus)
            except AssertionError:
                pass
            windows.append(dict(offset_seconds=offset,seconds=min(60,seconds-offset),resources=sample))
        responsive = (browser['passed'] and latency['navigation_p95_ms'] <= 5000 and
                      latency['wave_p95_ms'] <= 20000 and latency['file_p95_ms'] <= 10000 and
                      all(w['elapsed_ms'] <= 20000 for w in browser['waves']) and
                      all(f['elapsed_ms'] <= 10000 for f in flows))
        resource_valid = measured is not None and all(w['resources'] is not None for w in windows)
        facts.update(targets=list(targets),seconds=seconds,attack_lane=attack_lane,workers_per_target=4,
                     abuse_requests=len(abuse_rows),abuse_body_sha256=sha(heavy),abuse_body_bytes=len(heavy),
                     abuse_statuses=dict(Counter(str(row['status']) for row in abuse_rows)),
                     browser_requests=len(browser_rows),browser_active_seconds=browser_seconds,
                     browser_deadline_seconds=browser_deadline(seconds),
                     minimum_observation_seconds=observation_seconds,errors=errors,latency=latency,
                     integrity_passed=not errors and all(row['valid'] for row in abuse_rows),
                     responsiveness_passed=responsive,
                     coverage_passed=browser_seconds <= seconds+5,
                     resource_evidence_passed=resource_valid,resource_windows=windows,
                     resource_budget_passed=resource_valid and measured['observed_cpu_percent'] <= 80 and
                         all(w['resources']['observed_cpu_percent'] <= 80 for w in windows))
    if business_rate:
        from peak_business import assess_business
        facts['business'] = assess_business(rows, errors, business_rate, seconds)
    if user_mix:
        from business_user_load import summary
        user_rows = (lab.out / (name + '-users.json')).read_bytes()
        facts.update(user_mix=user_mix, users_sha256=sha(user_rows), users=summary(json.loads(user_rows)))
    delta=after['summary']['requests']-before['summary']['requests']
    if lab.fixture.get('proxy_tls'):
        write_rows=(lab.out/(name+'-writes.json')).read_bytes()
        assert delta>len(rows) and browser['https']
        carts=sum(bool(session.get('cart_roundtrip')) for wave in browser['waves'] for session in wave['sessions'])
        facts.update(https=True,proxy_tunnels=sum(proxy.tunnels for proxy in proxies),
                     gateway_request_delta=delta,unattributed_browser_requests=delta-len(rows),
                     writes=json.loads(write_rows),writes_sha256=sha(write_rows),storefront_cart_roundtrips=carts)
    else:
        assert delta == len(rows)
    lab.report['phases'].append(facts)
    lab.report.pop('active_phase',None)
    lab.save()
    print(name+': browser='+str(browser['passed'])+' statuses='+str(facts['statuses']),flush=True)
    return browser['passed']


def main():
    if not __debug__:
        raise RuntimeError('qualification requires assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--wsl-fixture',type=Path)
    parser.add_argument('--disposable-vm',action='store_true')
    parser.add_argument('--waves',type=int,default=4)
    parser.add_argument('--prior-files',type=Path,action='append',default=[])
    parser.add_argument('--linux-qualification',type=Path)
    parser.add_argument('--abuse-seconds',type=int,default=0)
    parser.add_argument('--gateway-cpu-quota',type=int,choices=[0,200,250],default=0)
    parser.add_argument('--gateway-gomaxprocs',type=int,choices=[0,2,3],default=0)
    parser.add_argument('--nat-client-buffer-mib',type=int,choices=[12,24],default=12)
    parser.add_argument('--nat-body-rate-kib',type=int,choices=[0,160,192],default=0)
    parser.add_argument('--nat-body-burst-kib',type=int,choices=[0,2048,3072,4096,5120],default=0)
    parser.add_argument('--reserve-upload-body',action='store_true')
    parser.add_argument('--shared-abuse-seconds',type=int,default=0)
    parser.add_argument('--trace-sync',action='store_true',help='Trace only owned gateway sync syscalls; requires the I/O diagnostic')
    parser.add_argument('--joint-io-screen',action='store_true',help='Run the owned four-phase short I/O diagnostic; cannot qualify endurance')
    parser.add_argument('--extended-endurance',action='store_true',help='Allow bounded 30-minute external and 60-minute shared-source phases')
    parser.add_argument('--business-peak',action='store_true',
                        help='Run only legitimate browser/API traffic and controlled path-deny markers')
    parser.add_argument('--business-scale', action='store_true',
                        help='Replay a ramp of modeled ERP and storefront users with browser canaries')
    parser.add_argument('--business-https-minutes', type=int, choices=[1,30])
    parser.add_argument('--business-https-midpoint', action='store_true')
    parser.add_argument('--isolated-gateway', action='store_true')
    parser.add_argument('--compose-preview',type=Path)
    args = parser.parse_args()
    assert sum(bool(option) for option in (args.business_peak,args.business_scale,args.business_https_minutes)) <= 1
    assert not args.business_https_midpoint or args.business_https_minutes == 1
    assert not args.isolated_gateway or args.business_https_minutes and args.gateway_cpu_quota == 250
    assert not args.compose_preview or args.business_https_minutes and args.wsl_fixture
    business = args.business_peak or args.business_scale or bool(args.business_https_minutes)
    assert not args.trace_sync or args.joint_io_screen,'sync trace requires I/O diagnostic mode'
    assert args.disposable_vm or args.wsl_fixture, 'select the disposable VM or an owned WSL2 fixture'
    assert 1 <= args.waves <= 20
    io_protocol=joint_io_protocol(args.abuse_seconds,args.shared_abuse_seconds,args.extended_endurance,args.wsl_fixture) if args.joint_io_screen else None
    schedule=None if io_protocol else endurance_schedule(args.abuse_seconds,args.shared_abuse_seconds,args.extended_endurance)
    assert not business or args.wsl_fixture and not args.abuse_seconds and not args.joint_io_screen
    assert business or args.abuse_seconds or (args.gateway_cpu_quota == 0 and args.nat_client_buffer_mib == 12)
    assert not args.reserve_upload_body or (args.nat_body_rate_kib,args.nat_body_burst_kib) in [(160,4096),(160,5120),(192,5120)]
    assert (args.nat_body_rate_kib,args.nat_body_burst_kib) in [(0,0),(160,2048),(160,3072),(160,4096),(160,5120),(192,5120)], 'unsupported body-rate qualification profile'
    assert business or args.abuse_seconds or args.nat_body_rate_kib == 0

    sources = ['qualify-browser-nat.py','browser_proxy.py','joint_fair_lab.py','joint_business_lab.py',
               'm4_joint_business_guest.py','m4_joint_fair_guest.py','m4_joint_domains.php','m4_joint_files.php',
               'm4_business_guest.py','m4_browser_seed.php','joint_upload_data.py','qualify-joint-fairness.py',
               'qualify-joint-abuse.py','m4_joint_abuse_state.php','m4_joint_store_state.php']
    if args.trace_sync:sources.append('sync_trace.py')
    if business:sources.extend(['peak_business.py','joint_io_probe.py'])
    if args.business_scale or args.business_https_minutes:sources.append('business_user_load.py')
    if args.compose_preview:sources.append('owned_compose_business.py')
    if args.joint_io_screen:sources.extend(['joint_io_probe.py','joint_io_host.ps1'])
    if args.wsl_fixture:
        from wsl_fair_lab import WSLFairLab
        sources.append('wsl_fair_lab.py')
        lab = WSLFairLab(args.package,sources,args.wsl_fixture,vcpus=4,lane_connections=64)
    else:
        lab = FairLab(args.package,sources,vcpus=4,lane_connections=64)
    lab.fixture['sync_trace']=args.trace_sync
    lab.report['sync_trace']=args.trace_sync
    lab.fixture['joint_io_screen']=args.joint_io_screen
    lab.report['joint_io_screen']=args.joint_io_screen
    lab.fixture['business_peak']=business
    lab.fixture['proxy_tls']=bool(args.business_https_minutes)
    lab.fixture['isolated_gateway']=args.isolated_gateway
    if args.compose_preview:
        preview=args.compose_preview.resolve(strict=True)
        lab.compose_archive=preview/'jiro-image.tar.gz'
        image_sha=sha(lab.compose_archive.read_bytes())
        checksums=dict(reversed(line.split()) for line in (preview/'SHA256SUMS').read_text().splitlines())
        assert image_sha==checksums['jiro-image.tar.gz']
        assert sha((preview/'image-id.txt').read_bytes())==checksums['image-id.txt']
        assert sha((preview/'.env').read_bytes())==checksums['.env']
        lab.fixture['compose_image']=dict(path=lab.remote+'/compose-image.tar.gz',sha256=image_sha,
            tag=(preview/'.env').read_text().strip().removeprefix('JIRO_IMAGE='),
            id=(preview/'image-id.txt').read_text().strip())
    if io_protocol is not None:
        lab.report['joint_io_protocol']=io_protocol
        lab.report['qualification_performed']=False
    lab.fixture['qualification_resources'] = dict(max_concurrent=64,max_connections=128)
    lab.fixture['gateway_cpu_quota_percent'] = args.gateway_cpu_quota
    lab.fixture['gateway_gomaxprocs'] = args.gateway_gomaxprocs
    lab.report.update(experiment='Chromium authenticated asset bursts and real shared TCP source',
                      qualification_resources=lab.fixture['qualification_resources'],files=[],screen_only=True)
    if schedule is not None: lab.report['endurance_schedule']=schedule
    lab.files = []
    source = lab.repo/'tools/application-check/browser-nat.cjs'
    lab.report['browser_source_sha256'] = sha(source.read_bytes())
    (lab.out/'source/browser-nat.cjs').write_bytes(source.read_bytes())
    content = lab.out/'upload-content.bin'
    content.write_bytes(upload_content('mixed-csv'))
    proxies = []
    original = None
    observer=None
    cpu_changed = False
    try:
        if not args.wsl_fixture:
            info = lab.info()
            assert 'VMState="poweroff"' in info and re.search(r'^cpus=1$',info,re.M)
            lab.run([lab.vbox,'modifyvm',lab.vm.name,'--cpus','4'])
            cpu_changed = True
        lab.start()
        scheme='https' if args.business_https_minutes else 'http'
        if args.business_https_minutes:
            tls=lab.fixture['tls_public']
            ca=lab.out/'proxy-ca.pem'
            ca.write_text(tls['ca'],encoding='ascii')
            lab.tls_context=ssl.create_default_context(cafile=str(ca))
        if args.joint_io_screen:
            from joint_io_probe import HostObserver
            observer=HostObserver(lab);observer.start()
        lab.report['gateway_cpu_control'] = lab.fixture['gateway_cpu_control']
        if args.linux_qualification:
            deadline = time.monotonic()+900
            while not args.linux_qualification.exists():
                assert time.monotonic() < deadline, 'Linux qualification did not finish'
                time.sleep(2)
            qualified = json.loads(args.linux_qualification.read_text())
            assert qualified['passed'] and qualified['package_sha256'] == lab.package_sha
            lab.report['linux_qualification_sha256'] = sha(args.linux_qualification.read_bytes())
        original = lab.admin('config')
        lab.report['original_policy'] = original
        users = application_seed(lab,'dolibarr',{})
        email = 'nat-'+lab.tag+'@example.invalid'
        seeded = application_seed(lab,'prestashop',dict(email=email,password=lab.fixture['prestashop']['password']))
        lab.report['seeded_nat_customer_id'] = seeded['customer_id']
        workflow = json.loads((lab.fixture_artifacts/'m4-business-2be162b6/results-19.json').read_text())
        if args.business_scale or args.business_https_minutes:
            lab.business_customer = int(next(case['customer_id'] for case in workflow['cases']
                                    if case['name']=='create, read and edit Unicode customer'))
        edited = lab.business_customer if args.business_https_minutes else None
        lab.report['store_before'] = fair.store_state(lab)
        lab.report['customers_before'] = fair.abuse.customer_state(lab, edited)
        prior_files = []
        prior_manifests = {}
        for manifest in args.prior_files:
            manifest = manifest.resolve(strict=True)
            assert manifest.name in ['files.json','recovered-files.json'] and manifest.parent.parent == lab.repo/'artifacts'
            assert re.fullmatch(r'm4-business-abuse-[a-f0-9]{8}',manifest.parent.name)
            prior_manifests[manifest.parent.name] = sha(manifest.read_bytes())
            prior_files.extend(json.loads(manifest.read_text()))
        lab.report['prior_file_manifests'] = prior_manifests
        if prior_files:
            lab.report['prior_files_verified'] = lab.guest('files',dict(files=prior_files))
        proxies = [BrowserProxy(lab,lane,tunnel_tls=bool(args.business_https_minutes))
                   for lane in ['upload','storefront','attacker','second-attacker']]
        urls = [proxy.start() for proxy in proxies]
        erp = scheme+'://erp.joint.test:'+str(lab.ports['proxy'])
        shop = scheme+'://shop.joint.test:'+str(lab.ports['proxy'])
        routes = {key:shop+urlsplit(value).path+('?' +urlsplit(value).query if urlsplit(value).query else '')
                  for key,value in lab.fixture['prestashop']['routes'].items()}
        invoice = next(case['invoice_id'] for case in workflow['cases'] if case['name']=='create, price and validate invoice')
        _,body = lab.send('dolibarr','control','GET','/api/index.php/invoices/'+str(invoice),
                         headers={'DOLAPIKEY':lab.fixture['dolibarr']['api_key']},validate=lambda status,data:status==200)
        lab.browser_fixture = dict(tag=lab.tag,proxies=urls,erpOrigin=erp,shopOrigin=shop,routes=routes,
            erpUsers=users,erpPassword=lab.fixture['dolibarr']['password'],natEmail=email,
            shopPassword=lab.fixture['prestashop']['password'],apiKey=lab.fixture['dolibarr']['api_key'],
            invoiceRef=json.loads(body)['ref'],uploadFixture=str(content),outputDirectory=str(lab.out))
        lab.business_invoice = (invoice, lab.browser_fixture['invoiceRef'])
        permissive = dict(max_concurrent=32,max_client_concurrent=0,client_requests_per_second=0,
                          client_burst=0,max_client_buffer_mib=0,admission_wait_ms=1000)
        strict = dict(max_concurrent=4,max_client_concurrent=3,client_requests_per_second=2,
                      client_burst=4,max_client_buffer_mib=5,admission_wait_ms=1000)
        candidate = dict(max_concurrent=32,max_client_concurrent=0,client_requests_per_second=30,
                         client_burst=96,max_client_buffer_mib=args.nat_client_buffer_mib,admission_wait_ms=1000)
        lab.report['nat_limits'] = candidate
        if args.reserve_upload_body:
            lab.report['body_reservations'] = dict(dolibarr=dict(method='POST',path='/api/index.php/documents/upload',kib_per_second=args.nat_body_rate_kib-32,burst_kib=args.nat_body_burst_kib-1024))
        if args.nat_body_rate_kib:
            candidate.update(client_body_kib_per_second=args.nat_body_rate_kib,
                             client_body_burst_kib=args.nat_body_burst_kib)
        if args.business_https_minutes:
            from business_user_load import controlled_warmup, run_replay, summary
            lab.browser_fixture['certificatePin']=tls['spki']
            lab.report.update(https_minutes=args.business_https_minutes,tls_ca_sha256=sha(ca.read_bytes()),
                              isolated_gateway=args.isolated_gateway)
            controlled_warmup(lab)
            users=(300,150) if args.business_https_midpoint else (100,50)
            seconds=60*args.business_https_minutes
            phase(lab,proxies,'https-business',candidate,True,15 if seconds==1800 else 4,
                  seconds=seconds,user_mix=users,browser_interval=120000 if seconds==1800 else 15000)
            facts=lab.report['phases'][-1]
            if args.business_https_minutes==30:
                opening=[(i/15,'dolibarr' if i%3 else 'prestashop',i,0) for i in range(150)]
                errors=[]
                replay=run_replay(lab,opening,True,'https-opening-wave',threading.Event(),errors,opening_wave=True)
                data=json.dumps(replay).encode()
                (lab.out/'https-opening-wave.json').write_bytes(data)
                lab.report['opening_wave']=dict(users=summary(replay),errors=errors,sha256=sha(data))
            lab.report['target_qualified']=(all(app['passed'] for app in facts['users'].values())
                and facts['responsiveness_passed'] and facts['coverage_passed']
                and facts['resource_budget_passed'] and not facts['errors']
                and facts['latency']['navigation_p95_ms'] <= 2000 and facts['writes']['restored']
                and len(facts['writes']['writes'])==args.business_https_minutes
                and facts['storefront_cart_roundtrips']==facts['waves']
                and all(app['passed'] for app in lab.report.get('opening_wave',{}).get('users',{}).values()))
            lab.report['candidate_browser_passed']=facts['browser_passed']
        elif args.business_scale:
            from business_user_load import controlled_warmup, scale
            lab.report['business_scale'] = True
            controlled_warmup(lab)
            scale(lab, phase, proxies, candidate)
        elif args.business_peak:
            from peak_business import verify_delivery
            lab.report['business_peak'] = True
            for name, rate, shared in [('business-baseline', 2, False), ('business-peak', 6, False),
                                       ('business-shared-source', 6, True)]:
                phase(lab, proxies, name, candidate, shared, 4, seconds=60, business_rate=rate)
            lab.report['candidate_browser_passed'] = all(p['browser_passed'] for p in lab.report['phases'])
        elif args.abuse_seconds:
            lab.report['abuse_endurance'] = True
            lab.report['budgets'] = dict(navigation_p95_ms=5000,wave_p95_ms=20000,file_p95_ms=10000,cpu_percent=80)
            profiles = [('nat-baseline',[], 'attacker'),('nat-erp-abuse',['dolibarr'],'attacker'),
                        ('nat-shop-abuse',['prestashop'],'attacker'),
                        ('nat-both-abuse',['dolibarr','prestashop'],'attacker'),
                        ('nat-shared-abuse',['dolibarr','prestashop'],'upload')]
            if args.joint_io_screen:
                profiles=[('nat-baseline',[],'attacker')]+[(name,['dolibarr','prestashop'],'attacker') for name in io_protocol['profiles'][1:]]
            for name,targets,lane in profiles:
                seconds = 60 if name=='nat-baseline' else args.abuse_seconds
                if name=='nat-shared-abuse' and args.shared_abuse_seconds:
                    seconds = args.shared_abuse_seconds
                phase(lab,proxies,name,candidate,True,seconds//15,
                      targets=targets,seconds=seconds,attack_lane=lane)
                if name == 'nat-baseline':
                    baseline = lab.report['phases'][-1]
                    lab.report['baseline_qualified'] = all(baseline[key] for key in [
                        'browser_passed','integrity_passed','responsiveness_passed',
                        'coverage_passed','resource_budget_passed'])
                    lab.save()
                    assert lab.report['baseline_qualified'], 'baseline failed; resolve host/workload limits before abuse qualification'
            lab.report['candidate_browser_passed'] = all(p['browser_passed'] for p in lab.report['phases'])
            lab.report['abuse_profile_qualified'] = all(p['browser_passed'] and p['integrity_passed'] and
                p['responsiveness_passed'] and p['coverage_passed'] and p['resource_budget_passed'] for p in lab.report['phases'])
            lab.report['external_source_profile_qualified'] = all(p['browser_passed'] and p['integrity_passed'] and
                p['responsiveness_passed'] and p['coverage_passed'] and p['resource_budget_passed'] for p in lab.report['phases'][:4])
            if args.joint_io_screen:
                lab.report['io_diagnostic_passed']=lab.report['abuse_profile_qualified']
                lab.report['abuse_profile_qualified']=False
                lab.report['external_source_profile_qualified']=False
        else:
            assert phase(lab,proxies,'reference',permissive,False,1,sequential=True), 'reference browser workflow failed'
            phase(lab,proxies,'strict-separate',strict,False,1)
            phase(lab,proxies,'strict-shared',strict,True,1)
            lab.report['candidate_browser_passed'] = phase(lab,proxies,'nat-candidate',candidate,True,args.waves)
        lab.report['files_verified'] = lab.guest('files',dict(files=lab.files))
        lab.report['store_after'] = fair.store_state(lab)
        lab.report['customers_after'] = fair.abuse.customer_state(lab,edited)
        assert lab.report['customers_before'] == lab.report['customers_after']
        for key in ['orders','order_detail']:
            assert lab.report['store_before'][key] == lab.report['store_after'][key]
        restore = dict(original,revision=lab.admin('config')['revision'])
        lab.admin('config/apply',dict(config=restore,reason='Restore owned policy after browser/NAT qualification'))
        lab.report['restored_policy'] = lab.admin('config')
        lab.report['final_status'] = lab.drain()
        browser_requests=sum(facts.get('unattributed_browser_requests',0) for facts in lab.report['phases'])
        assert lab.report['final_status']['summary']['requests'] == len(lab.records) + browser_requests
        lab.report['spool_after'] = lab.guest('spool')
        lab.capture()
        for name,digest in lab.report['sources'].items():
            assert sha((lab.repo/'scripts'/name).read_bytes()) == digest
        if observer is not None:observer.stop()
        lab.report['completed'] = True
        lab.report['passed'] = all(p.get('resource_evidence_passed',True) for p in lab.report['phases'])
        if business:
            from peak_business import verify_delivery
            lab.report['delivery_reconciled'] = verify_delivery(lab.out, lab.records, lab.report)
        if args.business_peak:
            lab.report['passed'] = all(p['business']['passed'] and p['responsiveness_passed']
                and p['coverage_passed'] and p['resource_budget_passed'] and p['proxy_errors'] == 0
                and p['latency']['navigation_p95_ms'] <= 2000 for p in lab.report['phases'])
        if args.business_scale or args.business_https_minutes:
            lab.report['passed'] = lab.report['target_qualified']
    finally:
        if observer is not None:
            try:observer.stop()
            except Exception as error:
                lab.report['host_observer_error']=type(error).__name__;lab.report['passed']=False
        for proxy in proxies:
            proxy.close()
        (lab.out/'files.json').write_text(json.dumps(lab.files))
        if lab.files and 'files_verified' not in lab.report:
            try:
                lab.report['files_verified'] = lab.guest('files',dict(files=lab.files))
            except Exception as error:
                lab.report['file_verification_error'] = type(error).__name__
        lab.close()
        if cpu_changed:
            info = lab.info()
            assert 'VMState="poweroff"' in info
            lab.run([lab.vbox,'modifyvm',lab.vm.name,'--cpus','1'])
            assert re.search(r'^cpus=1$',lab.info(),re.M)
            lab.report['original_cpu_restored'] = True
            lab.save()


if __name__ == '__main__':
    main()
