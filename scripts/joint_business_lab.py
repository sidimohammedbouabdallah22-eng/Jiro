"""Lifecycle and evidence helpers for the owned two-product M4 abuse lab."""
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import re
import shlex
import socket
import subprocess
import tarfile
import threading
import time
import uuid


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Lab:
    def __init__(self, package, sources, vcpus=1, wsl_artifacts=None):
        if not __debug__:
            raise RuntimeError('qualification requires Python assertions; do not use -O')
        self.repo = Path(__file__).resolve().parents[1]
        assert vcpus in [1,2,4]
        self.vcpus = vcpus
        self.package = package.resolve(strict=True)
        self.package_sha = sha(self.package.read_bytes())
        assert self.package_sha == Path(str(self.package) + '.sha256').read_text().split()[0]
        self.tag = uuid.uuid4().hex[:8]
        self.out = self.repo / 'artifacts' / ('m4-business-abuse-' + self.tag)
        self.out.mkdir()
        spec = importlib.util.spec_from_file_location('permissions', self.repo / 'scripts/qualify-applications.py')
        permissions = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(permissions)
        permissions.restrict_artifacts(self.out)
        source = self.out / 'source'
        source.mkdir()
        sources = list(sources)
        if 'm4_joint_business_guest.py' in sources and 'owned_lab_environment.py' not in sources:
            sources.append('owned_lab_environment.py')
        hashes = {}
        for name in sources:
            data = (self.repo / 'scripts' / name).read_bytes()
            (source / name).write_bytes(data)
            hashes[name] = sha(data)
        self.fixture_artifacts = wsl_artifacts or self.repo / 'artifacts'
        dol = json.loads((self.fixture_artifacts / 'm4-business-2be162b6/fixture.private.json').read_text())
        shop = json.loads((self.fixture_artifacts / 'm4-business-77aadf7d/fixture.private.json').read_text())
        assert dol['vm_dir'] == shop['vm_dir'] and dol['package_sha256'] == shop['package_sha256']
        if wsl_artifacts is None:
            self.vm = Path(dol['vm_dir']).resolve(strict=True)
            assert self.vm.parent == (self.repo / 'artifacts/m2-vms').resolve()
            assert re.fullmatch(r'openwaf-m2-24\.04-[a-f0-9]{8}', self.vm.name)
        self.vbox = r'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
        self.root, self.remote = '/var/lib/owaf-joint-' + self.tag, '/tmp/owaf-joint-' + self.tag
        with tarfile.open(self.package) as archive:
            server_sha = sha(archive.extractfile('usr/lib/openwaf/waf-server').read())
            collector_sha = sha(archive.extractfile('usr/lib/openwaf/event-collector').read())
        listeners = [socket.socket() for _ in range(3)]
        for listener in listeners:
            listener.bind(('127.0.0.1', 0))
        self.ports = dict(zip(['admin', 'proxy', 'collector'], [s.getsockname()[1] for s in listeners]))
        for listener in listeners:
            listener.close()
        self.fixture = dict(dolibarr=dol, prestashop=shop, ports=self.ports,
                            package=self.remote + '/candidate.tar.gz', package_sha256=self.package_sha,
                            server_sha256=server_sha, collector_sha256=collector_sha)
        self.report = dict(passed=False, server_sha256=server_sha, collector_sha256=collector_sha, package_sha256=self.package_sha,
                           vcpus=vcpus,
                           base_fixture_package_sha256=dol['package_sha256'],
                           sources=hashes, phases=[], cases=[], business_pilot_started=False,
                           scope='one Linux amd64 gateway, real ERP and storefront, synthetic inspection abuse')
        self.records, self.lock = [], threading.Lock()
        self.timing = threading.local()
        self.attempted, self.tunnel, self.ssh = False, None, None
        self.private = self.out / 'fixture.private.json'
        self.private.write_text(json.dumps(self.fixture))
        self.save()

    def run(self, argv, data=None, timeout=180, check=True):
        p = subprocess.run([str(x) for x in argv], input=data, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode:
            with (self.out / 'failure.private.txt').open('a', encoding='utf-8') as stream:
                stream.write('\nOwned command failure\n' + p.stdout + p.stderr)
            raise RuntimeError('owned lab command failed; inspect private evidence')
        return p

    def info(self):
        for _ in range(30):
            p = self.run([self.vbox, 'showvminfo', self.vm.name, '--machinereadable'], timeout=20, check=False)
            if p.returncode == 0 and re.search(r'^VMState=', p.stdout, re.M):
                return p.stdout
            time.sleep(1)
        raise RuntimeError('VM metadata unavailable')

    def guest(self, op, data=None):
        command = shlex.join(['sudo', 'python3', self.remote + '/m4_joint_business_guest.py', op,
                              '--root', self.root, '--sources', self.remote])
        return json.loads(self.run([*self.ssh, command], None if data is None else json.dumps(data)).stdout)

    def save(self):
        (self.out / 'result.json').write_text(json.dumps(self.report, indent=2))
        with self.lock:
            (self.out / 'requests.json').write_text(json.dumps(self.records))

    def admin(self, path, data=None):
        c = http.client.HTTPConnection('127.0.0.1', self.ports['admin'], timeout=30)
        try:
            c.request('GET' if data is None else 'POST', '/api/v1/' + path,
                      body=None if data is None else json.dumps(data),
                      headers={'Authorization': 'Bearer ' + self.fixture['token'], 'Content-Type': 'application/json'})
            r = c.getresponse()
            body = r.read(4 << 20)
            assert r.status == 200, 'administration operation failed: ' + str(r.status)
            return json.loads(body)
        finally:
            c.close()

    def send(self, app, label, method, path, body=None, headers=None, validate=None):
        start = time.perf_counter()
        due = getattr(self.timing, 'due', start)
        row = dict(app=app, label=label, sequence=getattr(self.timing, 'sequence', None),
                   start_delay_ms=(start-due)*1000, request_bytes=len(body or b''),
                   request_sha256=sha(body or b''), status=0, valid=False)
        c = http.client.HTTPConnection('127.0.0.1', self.ports['proxy'], timeout=45)
        try:
            c.request(method, path, body, {'Host': ('erp' if app == 'dolibarr' else 'shop') +
                      '.joint.test:' + str(self.ports['proxy']), 'Content-Type': 'application/json',
                      'User-Agent': 'OpenWAF owned CPU abuse qualification', **(headers or {})})
            r = c.getresponse()
            data = r.read((2 << 20) + 1)
            assert len(data) <= 2 << 20
            row.update(status=r.status, response_bytes=len(data), response_sha256=sha(data))
            row['valid'] = bool(validate(r.status, data)) if validate else True
            return r.status, data
        except Exception as error:
            row['error'] = type(error).__name__
            raise
        finally:
            end = time.perf_counter()
            row.update(service_ms=(end-start)*1000, scheduled_ms=(end-due)*1000)
            with self.lock:
                self.records.append(row)
            c.close()

    def configure_ssh(self, port, identity, known_hosts):
        opts = ['-i', identity, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
                '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=3',
                '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile='+str(known_hosts)]
        self.ssh = ['ssh', *opts, '-p', str(port), 'qualifier@127.0.0.1']
        self.scp = ['scp', *opts, '-P', str(port)]

    def create_tunnel(self, forwarding):
        return subprocess.Popen([str(x) for x in [*self.ssh[:-1], '-N', '-o',
            'ExitOnForwardFailure=yes', *forwarding, self.ssh[-1]]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def connect(self):
        info = self.info()
        self.report['vm_timing_profile'] = {key:re.search(r'^'+key+r'="([^"]+)"$',info,re.M)[1]
                                           for key in ['paravirtprovider','effparavirtprovider','hpet']}
        self.report['vm_timing_profile']['cpu_execution_cap'] = int(re.search(r'^cpuexecutioncap=(\d+)$',info,re.M)[1])
        assert 'cpus='+str(self.vcpus)+'\n' in info and 'memory=4096\n' in info
        # Refuse overlap with another qualification or an operator-owned session.
        assert 'VMState="poweroff"' in info, 'CPU lab requires the owned VM to be powered off first'
        port = re.search(r'Forwarding\(0\)="ssh,tcp,127\.0\.0\.1,(\d+),,22"', info)[1]
        self.configure_ssh(port,self.vm/'identity',self.vm/'known_hosts')
        self.run([self.vbox, 'startvm', self.vm.name, '--type', 'headless'])
        for _ in range(90):
            if self.run([*self.ssh, 'true'], check=False).returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError('SSH startup deadline exceeded')
        actual_cpus=int(self.run([*self.ssh,'getconf _NPROCESSORS_ONLN']).stdout)
        assert actual_cpus==self.vcpus
        self.report['guest_logical_cpus']=actual_cpus

    def start(self):
        self.connect()
        self.run([*self.ssh, 'mkdir -m 700 ' + self.remote])
        self.run([*self.scp, *(self.out/'source').iterdir(), 'qualifier@127.0.0.1:'+self.remote+'/'])
        self.run([*self.scp, self.package, 'qualifier@127.0.0.1:'+self.fixture['package']])
        if self.fixture.get('compose_image'):
            self.run([*self.scp,self.compose_archive,'qualifier@127.0.0.1:'+self.fixture['compose_image']['path']])
        self.attempted = True
        self.fixture = self.guest('setup', self.fixture)
        self.report['backend_keepalive_directives']=self.fixture.get('backend_keepalive_directives',{})
        self.report['sampler_version']=self.fixture.get('sampler_version',1)
        if 'io_schema' in self.fixture:self.report['io_schema']=self.fixture['io_schema']
        if 'sync_trace_start' in self.fixture:self.report['sync_trace_start']=self.fixture['sync_trace_start']
        self.report['guest_clocksource']=self.fixture['guest_clocksource']
        self.report['guest_kernel']=self.fixture['guest_kernel']
        if 'compose_proof' in self.fixture:
            self.report['compose_proof']=self.fixture['compose_proof']
        if 'allocation_profile' in self.fixture:
            self.report['allocation_profile']=self.fixture['allocation_profile']
        self.private.write_text(json.dumps(self.fixture))
        forwards = []
        for port in self.ports.values():
            forwards += ['-L', f'127.0.0.1:{port}:127.0.0.1:{port}']
        self.tunnel = self.create_tunnel(forwards)
        for _ in range(120):
            try:
                if self.admin('health')['healthy']:
                    break
            except (OSError, ValueError):
                pass
            time.sleep(.25)
        else:
            raise RuntimeError('joint gateway health deadline exceeded')
        self.report['spool_before'] = self.guest('spool')
        assert self.report['spool_before']['files'] == 0

    def drain(self):
        deadline = time.monotonic() + 90
        while True:
            status = self.admin('status')
            storage = status['storage']
            if status['summary']['event_persistence_errors'] or any(storage[key] for key in ['queue_dropped','write_failed','ingest_timeouts']):
                raise AssertionError('security event persistence failed; inspect retained counters and commit latency')
            if not status['resources']['active'] and not status['resources'].get('pending_admissions', 0) and not storage['pending_writes'] and not storage['export']['pending_records'] and storage['healthy'] and storage['export']['healthy']:
                break
            assert time.monotonic() < deadline, 'inspection or delivery did not drain'
            time.sleep(.25)
        assert status['summary']['event_persistence_errors'] == 0
        assert all(storage[k] == 0 for k in ['queue_dropped', 'write_failed', 'ingest_timeouts'])
        assert storage['healthy'] and storage['export']['healthy']
        assert status['resources']['reserved_buffer_bytes'] == 0
        return status

    def capture(self):
        try:
            journal = self.run([*self.ssh, 'sudo journalctl -u owaf-joint-'+self.tag+'-gateway.service --no-pager -o short-iso'],timeout=30,check=False)
            (self.out/'gateway-journal.private.log').write_text(journal.stdout+journal.stderr)
            self.report['gateway_journal_exit_code'] = journal.returncode
        except (OSError,subprocess.TimeoutExpired) as error:
            self.report['gateway_journal_error'] = type(error).__name__
        self.report['capture'] = self.guest('capture')
        for name, key in [('databases.tar', 'sha256'), ('resources.jsonl', 'resources_sha256')]:
            self.run([*self.scp, 'qualifier@127.0.0.1:'+self.root+'/'+name, self.out/name])
            assert sha((self.out/name).read_bytes()) == self.report['capture'][key]
        if self.report.get('joint_io_screen'):
            for name in ['io-pressure.jsonl','io-pressure-result.json']:
                if name in self.report['capture']:
                    self.run([*self.scp,'qualifier@127.0.0.1:'+self.root+'/'+name,self.out/name])
                    assert sha((self.out/name).read_bytes())==self.report['capture'][name]

        if self.report.get('sync_trace'):
            for name,digest in self.report['capture'].get('sync_trace',{}).get('files',{}).items():
                assert re.fullmatch(r'gateway-sync\.[1-9][0-9]{0,9}',name)
                self.run([*self.scp,'qualifier@127.0.0.1:'+self.root+'/'+name,self.out/name])
                assert sha((self.out/name).read_bytes())==digest

    def close(self):
        try:
            if self.attempted:
                if 'capture' not in self.report:
                    try:
                        self.report['failure_status'] = self.admin('status')
                        self.capture()
                    except Exception as error:
                        self.report['failure_capture_error'] = type(error).__name__
                try:
                    self.report['cleanup'] = self.guest('cleanup')
                except Exception as error:
                    self.report['cleanup'] = dict(restored=False, error=type(error).__name__)
                    self.report['passed'] = False
        finally:
            if self.tunnel:
                self.tunnel.terminate()
                self.tunnel.wait(timeout=20)
            try:
                self.shutdown()
            except Exception:
                self.report['passed']=False
                raise
            finally:
                self.save()
                print(self.out/'result.json', flush=True)

    def shutdown(self):
        if self.ssh and 'VMState="running"' in self.info():
            self.run([*self.ssh, 'sudo poweroff'], check=False)
            for _ in range(60):
                if 'VMState="poweroff"' in self.info():
                    break
                time.sleep(1)
            if 'VMState="running"' in self.info():
                self.report['shutdown_forced'] = True
                self.report['passed'] = False
                self.run([self.vbox, 'controlvm', self.vm.name, 'poweroff'])
        self.report['vm_powered_off'] = 'VMState="poweroff"' in self.info()


def resources(raw, begin, end, vcpus=1):
    if not __debug__:
        raise RuntimeError('resource verification requires Python assertions; do not use -O')
    samples = [json.loads(line) for line in raw.splitlines()]
    selected = [s for s in samples if begin['monotonic'] <= s['monotonic'] <= end['monotonic']]
    assert vcpus in [1,2,4] and all(s.get('cpus',1)==vcpus for s in selected)
    assert len(selected) >= 20
    assert selected[0]['monotonic']-begin['monotonic'] < 4 and end['monotonic']-selected[-1]['monotonic'] < 4
    assert all(b['monotonic']-a['monotonic'] < 4 for a, b in zip(selected, selected[1:]))
    span = selected[-1]['monotonic']-selected[0]['monotonic']
    result = dict(samples=len(selected), sampled_seconds=span, processes={}, containers={})
    for kind in ['processes', 'containers']:
        for name in selected[0][kind]:
            values = [s[kind][name] for s in selected]
            assert all(not v.get('unavailable') for v in values)
            assert all(b['cpu_seconds'] >= a['cpu_seconds'] for a, b in zip(values, values[1:]))
            facts = dict(cpu_percent=100*(values[-1]['cpu_seconds']-values[0]['cpu_seconds'])/span)
            if kind == 'processes':
                assert len({v['pid'] for v in values}) == 1
                facts.update(pid=values[0]['pid'], peak_rss_kib=max(v['rss_kib'] for v in values))
            else:
                assert all(v['oom_kill'] == 0 for v in values)
                facts.update(peak_memory_bytes=max(v['memory_bytes'] for v in values), oom_kill=0)
            result[kind][name] = facts
    first, last = selected[0]['host_cpu_ticks'], selected[-1]['host_cpu_ticks']
    result['guest_busy_percent'] = 100*(1-((last[3]+last[4])-(first[3]+first[4]))/(sum(last[:8])-sum(first[:8])))
    component = sum(v['cpu_percent'] for kind in ['processes', 'containers'] for v in result[kind].values())
    result['logical_cpus'] = vcpus
    result['component_cpu_percent_one_vcpu'] = component
    result['component_cpu_percent'] = component/vcpus
    if 'allocation' in selected[0]:
        values = [s['allocation'] for s in selected]
        for value in values:
            assert value['allocated_cpus'] == vcpus == 4
            assert value['cpu_max'] == '400000 100000'
            assert value['cpuset'] == '0-3' and value['memory_max'] == 4 << 30
            assert value['oom_kill'] == 0
        assert all(b['cpu_usage_usec'] >= a['cpu_usage_usec'] for a,b in zip(values,values[1:]))
        allocation_cpu = 100*(values[-1]['cpu_usage_usec']-values[0]['cpu_usage_usec'])/1e6/span/vcpus
        result['allocation_cpu_percent'] = allocation_cpu
        result['allocation_memory_peak_bytes'] = max(v['memory_current'] for v in values)
        if 'gateway_isolated_cpus' in selected[0]:
            assert all(s['gateway_isolated_cpus']=='4-6' and s['gateway_cpu_control']['cpu_max']=='250000 100000'
                       for s in selected)
            gateway_pool_cpu = sum(result['processes'][name]['cpu_percent'] for name in ('gateway','collector')) / 2.5
            result['gateway_isolated_cpus'] = '4-6'
            result['gateway_pool_cpu_percent'] = gateway_pool_cpu
            result['observed_cpu_percent'] = max(allocation_cpu, gateway_pool_cpu)
        else:
            result['observed_cpu_percent'] = max(component/vcpus, allocation_cpu)
    else:
        result['observed_cpu_percent'] = max(component/vcpus, result['guest_busy_percent'])
    result['min_available_kib'] = min(s['host_available_kib'] for s in selected)
    return result
