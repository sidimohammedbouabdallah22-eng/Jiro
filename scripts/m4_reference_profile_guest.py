"""Bounded business screen on the recovered reference; never creates lab fixtures."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

from joint_upload_data import upload_content

ROOT=Path('/var/lib/owaf-joint-066eb686')
SERVER='20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb'
POLICY='350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94'


def digest(data):return hashlib.sha256(data).hexdigest()


def p95(values):
    return sorted(values)[math.ceil(len(values)*.95)-1] if values else None


def security_refusal(status, body, retry_after):
    return ((status==403 and body.strip() in (b'Request blocked by security policy',b'Response blocked by security policy'))
        or (status==413 and body.strip()==b'Request body exceeds configured limit')
        or (status in (429,503) and retry_after is not None))


def acceptable(rows, uploads):
    navigation=[r['duration_ms'] for r in rows if r['role']=='navigation']
    return bool(navigation and uploads and all(r['valid'] for r in rows)
        and all(u['passed'] for u in uploads) and p95(navigation)<=2000
        and p95([u['duration_ms'] for u in uploads])<=10000)


class Screen:
    def __init__(self, tag, output, trace_sync=False, allocation_profile=None):
        self.tag=tag;self.output=output;self.trace_sync=trace_sync
        self.allocation_profile=allocation_profile
        self.server=SERVER
        if allocation_profile is not None:
            from reference_allocation_profile import validate, expected_limits, SERVER as current_server
            from linux_cgroup_resources import capture
            allocation_profile=dict(allocation_profile,members={**allocation_profile['members'],'generator':os.getpid()})
            validate(allocation_profile)
            marker=json.loads(Path('/etc/jiro-m4-owned-lab.json').read_text())
            if marker!={'scope':'owned-jiro-m4-lab','lab_id':allocation_profile['lab_id']}:
                raise RuntimeError('Owned allocation marker mismatch')
            if not expected_limits(capture(allocation_profile['allocation'],allocation_profile['members'])['limits']):
                raise RuntimeError('Four-CPU/four-GiB allocation required')
            self.allocation_profile=allocation_profile;self.server=current_server
        self.rows=[];self.files=[];self.phases=[];self.lock=threading.Lock()
        self.active=json.loads((ROOT/'active-deployment.json').read_text())
        self.fixture=json.loads((ROOT/'fixture.private.json').read_text())
        self.manifest=json.loads((ROOT/'observation/evidence/manifest.json').read_text())
        if digest(Path(self.active['binary']).read_bytes())!=self.server or digest(Path(self.active['policy']).read_bytes())!=POLICY:
            raise RuntimeError('Reference executable/policy differs from qualified subject')
        if (allocation_profile is None and os.cpu_count()!=4) or shutil.disk_usage(ROOT).free<3<<30:
            raise RuntimeError('Four CPUs and three GiB disk reserve required')
        unit='owaf-joint-066eb686-gateway.service'
        group=subprocess.check_output(['systemctl','show',unit,'-p','ControlGroup','--value'],text=True).strip()
        pid=subprocess.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True).strip()
        environment=Path('/proc/'+pid+'/environ').read_bytes().split(bytes([0]))
        self.controls=dict(cpu_max=Path('/sys/fs/cgroup'+group+'/cpu.max').read_text().strip(),
            gomaxprocs=[v.decode().split('=',1)[1] for v in environment if v.startswith(b'GOMAXPROCS=')])
        self.hierarchy=[]
        for path in [Path('/sys/fs/cgroup'+group),*Path('/sys/fs/cgroup'+group).parents]:
            if not path.is_relative_to('/sys/fs/cgroup'):break
            entry=dict(path=str(path))
            for file in ['cpu.max','cpuset.cpus.effective','memory.max']:
                entry[file]=(path/file).read_text().strip() if (path/file).exists() else None
            self.hierarchy.append(entry)
        if self.controls['cpu_max']!='250000 100000' or self.controls['gomaxprocs']!=['3']:
            raise RuntimeError('Native gateway CPU controls differ from the selected screen')
        self.context=ssl.create_default_context(cafile=self.active['proxy_certificate'])
        self.canaries={c['name']:c for c in self.manifest['canaries'] if c['name'] in ('dolibarr','prestashop')}
        for host in ['erp.joint.test','shop.joint.test']:
            if any(not ipaddress.ip_address(v[4][0]).is_loopback for v in socket.getaddrinfo(host,32819,type=socket.SOCK_STREAM)):
                raise RuntimeError('Reference origin is not loopback')
        self.key={'DOLAPIKEY':self.fixture['dolibarr']['api_key']}
        self.content=upload_content('mixed-csv')
        self.body=json.dumps(dict(payload='a'*(900*1024-32)+'é'),ensure_ascii=False).encode()
        self.attack=json.dumps(dict(payload='<script>alert(1)</script>')).encode()

    def send(self, app, role, method, path, body=None, headers=None, peer='127.0.0.3', check=None, scheduled_at=None):
        started=time.monotonic();code=0;data=b'';valid=False;error=None;refusal=False
        path+=('&' if '?' in path else '?')+'jiro_profile='+self.tag
        host='erp.joint.test' if app=='dolibarr' else 'shop.joint.test'
        connection=http.client.HTTPSConnection(host,32819,context=self.context,timeout=15,source_address=(peer,0))
        try:
            connection.request(method,path,body,{'Content-Type':'application/json','User-Agent':'Jiro reference profile '+self.tag,**(headers or {})})
            response=connection.getresponse();code=response.status;data=response.read((2<<20)+1)
            refusal=security_refusal(code,data,response.getheader('Retry-After'))
            valid=len(data)<=2<<20 and (check(code,data) if check else code in (200,403,413,429,503))
            if role=='attack':valid=valid and refusal
        except Exception as exception:error=type(exception).__name__
        finally:
            connection.close()
            with self.lock:self.rows.append(dict(application=app,role=role,status=code,valid=valid,error=error,
                duration_ms=round((time.monotonic()-(scheduled_at if scheduled_at is not None else started))*1000,3),
                request_duration_ms=round((time.monotonic()-started)*1000,3),security_refusal=refusal,
                response_sha256=digest(data) if code else None,response_bytes=len(data),
                observed_at=time.time(),body_bytes=len(body or b''),peer=peer))
        return code,data

    def navigation(self, app, due=None):
        canary=self.canaries[app];path=urllib.parse.urlsplit(canary['url']).path
        self.send(app,'navigation','GET',path,check=lambda c,d:c==200 and digest(d)==canary['sha256'],scheduled_at=due)

    def upload(self, phase, index, reference, due=None):
        started=time.monotonic() if due is None else due;name=f'jiro-profile-{self.tag}-{phase}-{index}.csv'
        file=dict(name=name,ref=reference,passed=False,deleted=False)
        with self.lock:self.files.append(file)
        body=json.dumps(dict(filename=name,modulepart='invoice',ref=reference,
            filecontent=base64.b64encode(self.content).decode(),fileencoding='base64',overwriteifexists=0)).encode()
        code,_=self.send('dolibarr','upload','POST','/api/index.php/documents/upload',body,self.key,check=lambda c,d:c==200)
        if code==200:
            path='/api/index.php/documents/download?'+urllib.parse.urlencode(dict(modulepart='invoice',original_file=reference+'/'+name))
            def valid(c,data):
                try:return c==200 and base64.b64decode(json.loads(data)['content'],validate=True)==self.content
                except (KeyError,ValueError,TypeError):return False
            code,data=self.send('dolibarr','download','GET',path,headers=self.key,check=valid)
            file['passed']=valid(code,data)
        file['duration_ms']=round((time.monotonic()-started)*1000,3)

    def phase(self, name, seconds, reference, abuse=False, shared=False):
        first=len(self.rows);first_file=len(self.files);stop=threading.Event()
        self.output.with_suffix('.progress.json').write_text(json.dumps(dict(phase=name,started_at=time.time())))
        def hostile(worker):
            peer='127.0.0.3' if shared else '127.0.0.10'
            sequence=0
            while not stop.is_set():
                app='dolibarr' if worker==0 else 'prestashop'
                payload=self.attack if sequence%5==0 else self.body
                role='attack' if sequence%5==0 else 'heavy-body'
                self.send(app,role,'POST','/jiro-observation.php',payload,peer=peer,
                    check=(lambda c,d:c in (403,429,503)) if role=='attack' else None)
                sequence+=1;stop.wait(.5)
        started=time.monotonic()
        # Preserve eight running workers, while uploads and hostile I/O cannot
        # occupy the navigation workers in the generator itself.
        with ThreadPoolExecutor(max_workers=4) as navigation_pool, ThreadPoolExecutor(max_workers=2) as upload_pool, ThreadPoolExecutor(max_workers=2) as hostile_pool:
            hostile_jobs=[hostile_pool.submit(hostile,i) for i in range(2)] if abuse else []
            jobs=[]
            try:
                for second in range(seconds):
                    delay=started+second-time.monotonic()
                    if delay>0:time.sleep(delay)
                    remaining=[]
                    for job in jobs:
                        if job.done():job.result()
                        else:remaining.append(job)
                    jobs=remaining
                    if len(jobs)>12:raise RuntimeError('Bounded legitimate worker backlog exceeded')
                    for app in ['dolibarr','prestashop']:jobs.append(navigation_pool.submit(self.navigation,app,started+second))
                    if second%30==0:jobs.append(upload_pool.submit(self.upload,name,second,reference,started+second))
            finally:stop.set()
            for job in [*jobs,*hostile_jobs]:job.result()
        rows=self.rows[first:];files=self.files[first_file:]
        self.phases.append(dict(name=name,seconds=seconds,requests=len(rows),uploads=len(files),
            navigation_p95_ms=p95([r['duration_ms'] for r in rows if r['role']=='navigation']),
            upload_workflow_p95_ms=p95([f['duration_ms'] for f in files]),passed=acceptable(rows,files)))
        self.output.with_suffix('.progress.json').write_text(json.dumps(dict(phase=name,finished_at=time.time(),passed=self.phases[-1]['passed'])))

    def cleanup(self):
        # Delete only this run's registered attachments through the native API.
        container=self.allocation_profile['cleanup_container'] if self.allocation_profile else 'jiro-clean-20261117-dolibarr-app'
        inspected=json.loads(subprocess.check_output(['docker','inspect',container]))[0]
        if self.allocation_profile and inspected['Config']['Labels'].get('jiro.coordinated')!=self.allocation_profile['cleanup_label']:
            raise RuntimeError('Owned application cleanup label mismatch')
        addresses=[v['IPAddress'] for v in inspected['NetworkSettings']['Networks'].values() if v['IPAddress']]
        if len(addresses)!=1 or not ipaddress.ip_address(addresses[0]).is_private:
            raise RuntimeError('Owned application cleanup target is ambiguous')
        for file in self.files:
            if not file['name'].startswith('jiro-profile-'+self.tag+'-') or '/' in file['name']:
                raise RuntimeError('Unexpected cleanup filename')
            connection=http.client.HTTPConnection(addresses[0],80,timeout=10)
            try:
                path='/api/index.php/documents?'+urllib.parse.urlencode(dict(modulepart='invoice',original_file=file['ref']+'/'+file['name']))
                connection.request('DELETE',path,headers={**self.key,'Host':'erp.joint.test'})
                response=connection.getresponse();response.read(65536)
                file['deleted']=response.status in (200,204,404)
                connection.close()
                connection=http.client.HTTPConnection(addresses[0],80,timeout=10)
                check='/api/index.php/documents/download?'+urllib.parse.urlencode(dict(modulepart='invoice',original_file=file['ref']+'/'+file['name']))
                connection.request('GET',check,headers={**self.key,'Host':'erp.joint.test'})
                response=connection.getresponse();response.read((2<<20)+1)
                file['deleted']=file['deleted'] and response.status==404
            finally:connection.close()

    def run(self):
        samples=[];sampling_began=time.monotonic()
        tracer=None;trace_error=None
        if self.trace_sync:
            trace_path=self.output.with_suffix('.sync.log');trace_path.touch(mode=0o600,exist_ok=False)
            error_path=self.output.with_suffix('.sync-error.log');trace_error=error_path.open('x')
            os.chmod(error_path,0o600)
            pids=[subprocess.check_output(['systemctl','show',unit,'-p','MainPID','--value'],text=True).strip()
                for unit in ['owaf-joint-066eb686-gateway.service','owaf-joint-066eb686-collector.service']]
            if any(not p.isdigit() or int(p)<2 for p in pids):raise RuntimeError('Owned tracing subjects unavailable')
            tracer=subprocess.Popen(['strace','-f','-ttt','-T','-yy','-e','trace=fsync,fdatasync',
                '-p',pids[0],'-p',pids[1],'-o',str(trace_path)],
                stdout=subprocess.DEVNULL,stderr=trace_error)
        sampler_output=self.output.with_suffix('.resources.jsonl')
        sampler_stop=self.output.with_suffix('.sampler-stop')
        sampler_args=[sys.executable,str(Path(__file__).with_name('reference_resource_sampler.py')),
            '--output',str(sampler_output),'--stop',str(sampler_stop),'--seconds','600','--generator',str(os.getpid())]
        if self.allocation_profile:
            members=self.output.with_suffix('.members.json')
            members.write_text(json.dumps(self.allocation_profile['members']));members.chmod(0o600)
            sampler_args+=['--allocation',self.allocation_profile['allocation'],'--members',str(members)]
        sampler=subprocess.Popen(sampler_args,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        report=dict(scope='lab',functional_only=False,capacity_qualification=False,
            screen_only=True,tag=self.tag,server_sha256=self.server,policy_sha256=POLICY,
            resource_profile=dict(vcpus=4,memory_mib=4096,gateway_cpu_percent=250,gomaxprocs=3),
            phases=self.phases,files=self.files,requests=self.rows,business_pilot_started=False)
        report['native_controls']=self.controls;report['resource_samples']=samples
        report['control_hierarchy']=self.hierarchy
        report['sampler_mode']='independent-process'
        if self.allocation_profile:
            report['allocation_profile']=self.allocation_profile
            report['sampler_mode']='independent-process-cgroup-v2'
        report['sync_trace_requested']=self.trace_sync
        report['screen_source_sha256']=digest(Path(__file__).read_bytes())
        report['upload_source_sha256']=digest(Path(__file__).with_name('joint_upload_data.py').read_bytes())
        try:
            code,data=self.send('dolibarr','invoice-selection','GET','/api/index.php/invoices?limit=1',headers=self.key,check=lambda c,d:c==200)
            invoices=json.loads(data)
            if code!=200 or not invoices or not re.fullmatch(r'[A-Za-z0-9_.-]+',invoices[0]['ref']):
                raise RuntimeError('Existing owned invoice required')
            reference=invoices[0]['ref']
            self.phase('baseline',60,reference)
            self.phase('separate-source',120,reference,True)
            self.phase('shared-source',120,reference,True,True)
            if not all(p['passed'] for p in self.phases):raise RuntimeError('Responsiveness or legitimate workflow gate failed')
            report['screen_passed']=True
        except Exception as error:
            report.update(screen_passed=False,error_type=type(error).__name__,error=str(error))
        finally:
            try:self.cleanup()
            except Exception as error:report.update(screen_passed=False,cleanup_error_type=type(error).__name__)
            sampler_stop.touch(mode=0o600)
            try:sampler.wait(timeout=5)
            except subprocess.TimeoutExpired:
                sampler.terminate();sampler.wait(timeout=5)
            report['sampler_exit_code']=sampler.returncode
            if sampler_output.exists():
                samples.extend(json.loads(line) for line in sampler_output.read_text().splitlines())
            if tracer is not None:
                if tracer.poll() is None:
                    tracer.send_signal(signal.SIGINT)
                    try:tracer.wait(timeout=5)
                    except subprocess.TimeoutExpired:tracer.kill();tracer.wait(timeout=5)
                report['sync_trace_exit_code']=tracer.returncode
                trace_error.close()
                report['sync_trace_bytes']=self.output.with_suffix('.sync.log').stat().st_size
            cpu=[s['aggregate_cpu_percent'] for s in samples if 'aggregate_cpu_percent' in s]
            windows=[sum(cpu[i:i+60])/60 for i in range(len(cpu)-59)]
            elapsed=time.monotonic()-sampling_began
            gaps=[b['monotonic']-a['monotonic'] for a,b in zip(samples,samples[1:])]
            report['resource_coverage_passed']=bool(sampler.returncode==0 and samples and len(samples)>=elapsed*.8
                and max(gaps,default=elapsed)<=5 and time.monotonic()-samples[-1]['monotonic']<=5)
            report['maximum_60_sample_cpu_percent']=max(windows) if windows else None
            report['headroom_passed']=bool(report['resource_coverage_passed'] and len(cpu)>=len(samples)-1
                and windows and max(windows)<=80 and min(s['available_memory_kib'] for s in samples)>=256*1024)
            if self.allocation_profile:
                from reference_allocation_profile import assess_resources
                report['host_diagnostic_maximum_60_sample_cpu_percent']=report['maximum_60_sample_cpu_percent']
                report['allocation_accounting']=assess_resources(samples,self.allocation_profile)
                report['maximum_60_sample_cpu_percent']=report['allocation_accounting']['maximum_60_sample_cpu_percent']
                report['headroom_passed']=report['resource_coverage_passed'] and report['allocation_accounting']['passed']
            report['screen_passed']=report.get('screen_passed',False) and report['headroom_passed']
            report['cleanup_passed']=all(f['deleted'] for f in self.files)
            report['screen_passed']=report.get('screen_passed',False) and report['cleanup_passed']
            report['policy_unchanged']=digest(Path(self.active['policy']).read_bytes())==POLICY
            report['screen_passed']=report['screen_passed'] and report['policy_unchanged']
            self.output.write_text(json.dumps(report,indent=2)+'\n');self.output.chmod(0o600)
        return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--tag',required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--trace-sync',action='store_true')
    parser.add_argument('--allocation-profile',type=Path,help='Explicit pinned owned-WSL cgroup profile')
    args=parser.parse_args()
    if not re.fullmatch('[a-f0-9]{8}',args.tag) or not args.output.resolve().is_relative_to(ROOT):raise ValueError('Owned run required')
    try:
        profile=None
        if args.allocation_profile:
            if not args.allocation_profile.resolve().is_relative_to(ROOT) or args.allocation_profile.stat().st_size>16384:
                raise ValueError('Bounded owned allocation profile required')
            profile=json.loads(args.allocation_profile.read_text())
        report=Screen(args.tag,args.output,args.trace_sync,profile).run()
        raise SystemExit(0 if report['screen_passed'] else 1)
    except Exception as error:
        args.output.write_text(json.dumps(dict(scope='lab',screen_only=True,capacity_qualification=False,
            screen_passed=False,error_type=type(error).__name__,error=str(error)))+'\n')
        args.output.chmod(0o600)
        raise SystemExit(1)
