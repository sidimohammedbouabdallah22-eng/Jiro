"""Bounded diagnostic I/O and allowlisted status observations; no WAF policy changes."""
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time


def error_class(message):
    # Never retain arbitrary error text, endpoints, paths, tokens or payloads.
    if not message:return 'none'
    if message=='collector request failed (network, TLS or timeout)':return 'collector_transport'
    if re.fullmatch(r'collector returned HTTP [1-5][0-9]{2}',message):return 'collector_http'
    if message.startswith('collector acknowledgement') or message=='collector did not acknowledge this complete batch':return 'collector_acknowledgement'
    if message=='context deadline exceeded':return 'local_deadline_ambiguous'
    if 'database is locked' in message or 'SQLITE_BUSY' in message:return 'local_database_busy'
    return 'redacted_other'


def safe_status(status):
    store=status['storage'];export=store['export']
    counters=['pending_writes','queued','queue_dropped','write_failed','committed_records','committed_occurrences','ingest_timeouts','write_retries','max_commit_ms']
    deliveries=['pending_records','pending_bytes','acked_records','acked_occurrences','attempts','failures']
    result=dict(available=True,storage={k:store[k] for k in counters},export={k:export[k] for k in deliveries})
    for group in ['storage','export']:
        assert all(type(v) in (int,float) and math.isfinite(v) and v>=0 for v in result[group].values())
    assert type(store['healthy']) is bool and type(export['healthy']) is bool
    result['storage'].update(healthy=store['healthy'],error_class=error_class(store.get('last_error','')))
    result['export'].update(healthy=export['healthy'],error_class=error_class(export.get('last_error','')))
    return result


def observe_status(port,token):
    begin=time.monotonic();wall=time.time();connection=http.client.HTTPConnection('127.0.0.1',port,timeout=.5)
    try:
        connection.request('GET','/api/v1/status',headers={'Authorization':'Bearer '+token})
        response=connection.getresponse();body=response.read((4<<20)+1)
        assert response.status==200 and len(body)<=4<<20
        result=safe_status(json.loads(body))
    except (OSError,ValueError,KeyError,AssertionError,http.client.HTTPException):result=dict(available=False)
    finally:connection.close()
    result.update(monotonic=begin,wall=wall,elapsed_ms=(time.monotonic()-begin)*1000)
    return result


def pressure(root,seconds=90):
    root=Path(root)
    if type(seconds) is not int or not 1<=seconds<=90:raise ValueError('bounded_pressure_duration_required')
    if not root.is_absolute() or not root.is_dir() or root.is_symlink():raise ValueError('existing_private_root_required')
    payload=os.urandom(1<<20);begin=time.monotonic();count=0
    with (root/'io-pressure.jsonl').open('x',encoding='utf-8',buffering=1) as trace:
        with (root/'io-pressure.bin').open('x+b') as file:
            while count<360 and time.monotonic()-begin<seconds and not (root/'io-pressure.stop').exists():
                start=time.monotonic();file.seek((count%16)*len(payload))
                if file.write(payload)!=len(payload):raise OSError('partial_pressure_write')
                file.flush();written=time.monotonic();os.fsync(file.fileno());end=time.monotonic();count+=1
                trace.write(json.dumps(dict(finished_wall=time.time(),started=start,finished=end,bytes=len(payload),write_ms=(written-start)*1000,sync_ms=(end-written)*1000))+'\n')
                due=end+.25
                while time.monotonic()<due and not (root/'io-pressure.stop').exists():time.sleep(min(.05,max(0,due-time.monotonic())))
            size=file.seek(0,os.SEEK_END);assert size==min(count,16)*len(payload)
            file.seek(0);actual=hashlib.file_digest(file,'sha256').hexdigest()
            expected=hashlib.sha256()
            for _ in range(min(count,16)):expected.update(payload)
            assert actual==expected.hexdigest()
    result=dict(schema=1,completed=True,writes=count,written_bytes=count*len(payload),file_bytes=size,file_sha256=actual,file_verified=True,begin=begin,end=time.monotonic(),stopped_by='request' if (root/'io-pressure.stop').exists() else 'ceiling')
    with (root/'io-pressure-result.json').open('x',encoding='utf-8') as output:json.dump(result,output)
    return result


class HostObserver:
    def __init__(self,lab):self.lab=lab;self.process=None;self.finished=False
    def start(self):
        assert not any((self.lab.out/name).exists() for name in ['host-io.private.jsonl','host-io-result.json','host-io.stop'])
        self.process=subprocess.Popen(['powershell.exe','-NoProfile','-NonInteractive','-File',str(self.lab.out/'source/joint_io_host.ps1'),'-Root',str(self.lab.out),'-OwnerProcessId',str(os.getpid())],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    def stop(self):
        if self.finished or self.process is None:return
        (self.lab.out/'host-io.stop').touch()
        try:code=self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.finished=True
            self.process.terminate();self.process.wait(timeout=10)
            self.lab.report['host_io_observation']=dict(completed=False,forced=True)
            raise RuntimeError('host_observer_shutdown_timeout')
        self.finished=True
        assert code==0,'host_counter_observation_failed'
        files=['host-io.private.jsonl','host-io-result.json']
        self.lab.report['host_io_observation']=dict(completed=True,files={name:hashlib.sha256((self.lab.out/name).read_bytes()).hexdigest() for name in files})
