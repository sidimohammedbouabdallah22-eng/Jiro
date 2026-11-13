"""Bounded filesystem/SQLite timing diagnostics; never deployment qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time


def stats(samples):
    ordered=sorted(samples)
    if not ordered: raise ValueError('missing_latency_samples')
    return dict(operations=len(samples),p50_ms=ordered[int((len(ordered)-1)*.5)],
        p95_ms=ordered[int((len(ordered)-1)*.95)],max_ms=ordered[-1],samples_ms=samples)


def idle_owned_wsl(lab_id):
    if os.name!='posix' or not lab_id: raise ValueError('owned_linux_required')
    marker=json.loads(Path('/etc/jiro-m4-owned-lab.json').read_text())
    if marker!=dict(lab_id=lab_id,scope='owned-jiro-m4-lab'): raise ValueError('ownership_mismatch')
    virt=subprocess.check_output(['systemd-detect-virt'],text=True,timeout=10).strip()
    if virt!='wsl': raise ValueError('owned_wsl_required')
    if subprocess.run(['pgrep','-x','waf-server'],stdout=subprocess.DEVNULL,timeout=10).returncode!=1:
        raise ValueError('waf_must_be_stopped')
    active=subprocess.run(['systemctl','is-active','docker.service'],capture_output=True,text=True,timeout=10)
    if active.stdout.strip()=='active':
        if subprocess.check_output(['docker','ps','-q'],text=True,timeout=15).strip(): raise ValueError('containers_must_be_stopped')
    else:
        containerd=subprocess.run(['systemctl','is-active','containerd.service'],capture_output=True,text=True,timeout=10)
        if active.stdout.strip() not in ['inactive','failed'] or containerd.stdout.strip() not in ['inactive','failed']:
            raise ValueError('container_runtime_state_unverified')
    return dict(waf_stopped=True,running_containers=0,environment='owned-wsl')


def probe(root,operations=64,artifact_writes=8,seconds=45):
    if type(operations) is not int or not 1<=operations<=128 or type(artifact_writes) is not int or not 0<=artifact_writes<=16:
        raise ValueError('bounded_operation_counts_required')
    if type(seconds) is not int or not 1<=seconds<=90: raise ValueError('bounded_deadline_required')
    root=Path(root)
    if not root.is_absolute() or root.exists() or root.is_symlink(): raise ValueError('new_absolute_directory_required')
    if shutil.disk_usage(root.parent).free<32<<20: raise ValueError('insufficient_probe_space')
    root.mkdir(mode=0o700)
    started=time.perf_counter();deadline=started+seconds
    def measure(action):
        if time.perf_counter()>=deadline: raise TimeoutError('probe_deadline_exceeded')
        begin=time.perf_counter();action();return (time.perf_counter()-begin)*1000
    payload=b'owned-jiro-storage-probe\0' * 256;payload=payload[:4096]
    sync=[]
    with (root/'fsync.bin').open('xb') as file:
        def write_sync():
            if file.write(payload)!=len(payload): raise OSError('partial_probe_write')
            file.flush();os.fsync(file.fileno())
        for _ in range(operations):sync.append(measure(write_sync))
    if (root/'fsync.bin').read_bytes()!=payload*operations: raise ValueError('fsync_payload_changed')
    sql_modes={}
    for mode in ['DELETE','WAL']:
        sql=[];database=root/('probe-'+mode.lower()+'.db');connection=sqlite3.connect(database,isolation_level=None,timeout=1)
        try:
            if connection.execute('PRAGMA journal_mode='+mode).fetchone()[0]!=mode.lower(): raise ValueError('journal_mode_not_enabled')
            connection.execute('PRAGMA synchronous=FULL')
            if connection.execute('PRAGMA synchronous').fetchone()[0]!=2: raise ValueError('full_sync_not_enabled')
            connection.execute('CREATE TABLE payloads(id INTEGER PRIMARY KEY,data BLOB NOT NULL)')
            for index in range(operations):
                def commit(index=index):
                    connection.execute('BEGIN IMMEDIATE');connection.execute('INSERT INTO payloads VALUES(?,?)',(index,payload));connection.execute('COMMIT')
                sql.append(measure(commit))
            if connection.execute('PRAGMA integrity_check').fetchone()[0]!='ok': raise ValueError('sqlite_integrity_failed')
            if connection.execute('SELECT count(*),sum(length(data)) FROM payloads').fetchone()!=(operations,operations*len(payload)):
                raise ValueError('sqlite_payload_changed')
        finally:connection.close()
        sql_modes[mode.lower()]=stats(sql)
    content=json.dumps(dict(synthetic='x'*(6<<20)),separators=(',',':')).encode();artifact=[]
    with (root/'artifact.json').open('xb') as file:
        def publish():
            file.seek(0);file.truncate()
            if file.write(content)!=len(content): raise OSError('partial_artifact_write')
            file.flush()
        for _ in range(artifact_writes):artifact.append(measure(publish))
    if artifact_writes and hashlib.sha256((root/'artifact.json').read_bytes()).digest()!=hashlib.sha256(content).digest():
        raise ValueError('artifact_payload_changed')
    return dict(schema=1,kind='storage-timing-probe',completed=True,qualification_performed=False,
        platform_stability_qualified=False,capacity_qualification=False,scope='synthetic-idle-storage-diagnostic',
        fsync=stats(sync),sqlite_full_delete=sql_modes['delete'],sqlite_full_wal=sql_modes['wal'],artifact_publication=stats(artifact) if artifact else None,
        payload_bytes=len(payload),artifact_bytes=len(content),sqlite_rows_verified=operations,
        elapsed_seconds=time.perf_counter()-started)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--owned-wsl-lab-id');args=parser.parse_args()
    preconditions=idle_owned_wsl(args.owned_wsl_lab_id) if os.name=='posix' else dict(environment='windows-host')
    result=probe(args.root);result['preconditions']=preconditions
    (args.root/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result))


if __name__=='__main__':main()
