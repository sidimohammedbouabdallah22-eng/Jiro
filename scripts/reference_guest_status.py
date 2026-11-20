"""Return bounded, secret-free status for the local observation window."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import time

ROOT = Path('/var/lib/owaf-joint-066eb686/observation')


def boot_metadata():
    line=next(line for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime '))
    return float(line.split()[1]),Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def status():
    boot_epoch,boot_id=boot_metadata()
    units = ['owaf-joint-066eb686-gateway.service', 'owaf-joint-066eb686-collector.service',
             'jiro-observation-pilot.timer', 'jiro-observation-pilot-alerts.timer',
             'jiro-observation-pilot-supervisor.timer']
    result = subprocess.run(['systemctl','is-active',*units],capture_output=True,text=True,timeout=5)
    checks = {'services':result.returncode==0}
    with closing(sqlite3.connect((ROOT/'evidence/evidence.db').as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        sample = db.execute('SELECT finished,healthy FROM samples ORDER BY started DESC LIMIT 1').fetchone()
        checks['lab_scope'] = db.execute('SELECT mode FROM entry').fetchone()[0]=='lab_observation'
        count = db.execute('SELECT count(*) FROM samples').fetchone()[0]
    polls={}
    pending_counts={}
    for name in ('alerts','supervisor'):
        with closing(sqlite3.connect((ROOT/name/'outbox.db').as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
            last = db.execute('SELECT last_poll FROM meta').fetchone()[0]
            pending = db.execute('SELECT count(*) FROM outbox WHERE acked=0').fetchone()[0]
            polls[name]=last
            pending_counts[name]=pending
    # Read the comparison clock after fetching timestamps: a sampler/watchdog
    # can commit while systemctl or a database read is in progress. Its timestamp
    # must not be compared against a stale clock captured before that work.
    now = time.time()
    checks['sample'] = bool(sample and sample[1] == 1 and boot_epoch <= sample[0] <= now and now-sample[0] <= 180)
    for name,last in polls.items():
        checks[name] = boot_epoch <= last <= now and now-last <= 180 and pending_counts[name]==0
    return dict(healthy=all(checks.values()), checks=checks, samples=count,
                sample_age_seconds=round(now-sample[0],1) if sample else None,
                business_pilot_started=False,last_sample_at=sample[0] if sample else None,
                watchdog_polls=polls,boot_id=boot_id,boot_epoch=boot_epoch)


if __name__=='__main__':
    try:
        print(json.dumps(status()))
    except Exception:
        print(json.dumps(dict(healthy=False, reason='observation_status_unavailable')))
