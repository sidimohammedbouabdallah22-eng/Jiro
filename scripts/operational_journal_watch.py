"""Owned-VM fault injector: freeze a live journal transaction without DB writes."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import time


def hot(path):
    try:
        with path.open('rb') as source:
            return source.read(8) == bytes.fromhex('d9d505f920a163d7')
    except FileNotFoundError:
        return False


def identity(pid):
    return Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[19]


def frozen(pid):
    threads=list(Path(f'/proc/{pid}/task').iterdir())
    return bool(threads) and all(re.search(r'^State:\s+[Tt]',(thread/'status').read_text(),re.M) for thread in threads)


def atomic_marker(path,value):
    temporary=path.with_suffix('.next')
    temporary.write_text(json.dumps(value))
    temporary.chmod(0o600)
    temporary.replace(path)


def stop_tracer(tracer):
    if tracer is not None and tracer.poll() is None:
        tracer.terminate()
        try:tracer.wait(timeout=2)
        except subprocess.TimeoutExpired:
            tracer.kill();tracer.wait(timeout=2)


def watch(root):
    if os.geteuid()!=0 or not re.fullmatch(r'/var/lib/owaf-m2-[a-f0-9]{8}',str(root)):
        raise RuntimeError('owned operational root required')
    if subprocess.check_output(['systemd-detect-virt','--vm'],text=True).strip()!='oracle':
        raise RuntimeError('owned disposable VirtualBox VM required')
    fixture=json.loads((root/'fixture.json').read_text())
    pid=int(subprocess.check_output(['systemctl','show','openwaf.service','-p','MainPID','--value'],text=True))
    if pid<=1:raise RuntimeError('active owned gateway required')
    start=identity(pid)
    digest=hashlib.sha256(Path(f'/proc/{pid}/exe').read_bytes()).hexdigest()
    binary=Path(fixture.get('binary_root',root/'bin'))/fixture['active_version']/'waf-server'
    if root not in binary.resolve().parents or digest!=hashlib.sha256(binary.read_bytes()).hexdigest():
        raise RuntimeError('gateway executable mismatch')
    journal=Path(fixture['state'])/'events.db-journal'
    tracer_path=shutil.which('strace')
    if not tracer_path:raise RuntimeError('owned VM requires strace for bounded sync-delay fault injection')
    trace=dict(sync_delay_ms=1000,tracer_sha256=hashlib.sha256(Path(tracer_path).read_bytes()).hexdigest(),
        tracer_version=subprocess.check_output([tracer_path,'--version'],text=True).splitlines()[0])
    stopped=False
    tracer=None
    try:
        # Delay real sync syscalls without replacing their result or changing
        # the executable. This creates an observable cut window, not a timing
        # benchmark. Attach only after the host has fsynced its API oracle.
        tracer=subprocess.Popen([tracer_path,'-f','-qq','-e','trace=fsync,fdatasync',
            '-e','inject=fsync:delay_enter=1s','-e','inject=fdatasync:delay_enter=1s',
            '-p',str(pid),'-o','/dev/null'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            if tracer.poll() is not None:raise RuntimeError('owned sync-delay tracer could not attach')
            threads=list(Path(f'/proc/{pid}/task').iterdir())
            if threads and all(re.search(r'^TracerPid:\s+'+str(tracer.pid)+r'\s*$',(thread/'status').read_text(),re.M) for thread in threads):break
            time.sleep(.01)
        else:raise RuntimeError('owned sync-delay tracer attachment deadline exceeded')
        atomic_marker(root/'journal-watch-ready.json',dict(executable_sha256=digest,attached_threads=len(threads),**trace))
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if tracer.poll() is not None:raise RuntimeError('owned sync-delay tracer exited early')
            if identity(pid)!=start:raise RuntimeError('gateway identity changed')
            if hot(journal):
                os.kill(pid,signal.SIGSTOP)
                stopped=True
                is_frozen=False
                for _ in range(500):
                    if frozen(pid):
                        is_frozen=True;break
                    time.sleep(.001)
                if is_frozen and identity(pid)==start and hot(journal):
                    atomic_marker(root/'journal-observed.json',dict(pid=pid,start_ticks=start,
                        executable_sha256=digest,hot_header=True,process_stopped=True,**trace))
                    # The host must cut power promptly. Resume on abandonment.
                    time.sleep(15)
                    return
                os.kill(pid,signal.SIGCONT)
                stopped=False
            time.sleep(.001)
        raise RuntimeError('active hot-journal observation deadline exceeded')
    finally:
        try:stop_tracer(tracer)
        finally:
            if stopped:
                try:
                    if identity(pid)==start:os.kill(pid,signal.SIGCONT)
                except (FileNotFoundError,ProcessLookupError):pass


def terminate(signum,frame):
    raise SystemExit(0)


if __name__=='__main__':
    signal.signal(signal.SIGTERM,terminate)
    watch(Path(sys.argv[1]))
