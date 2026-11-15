"""Actual packaged Linux gateway must close cleanly at observable readiness."""
import os
from contextlib import closing
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request


@unittest.skipUnless(sys.platform=='linux' and os.environ.get('OPENWAF_RECOVERY_CANDIDATE'),
    'requires the exact packaged Linux candidate')
class StartupTerminationTests(unittest.TestCase):
    def test_sigterm_behind_blocked_startup_log_releases_cold_database(self):
        self.exercise(Path(os.environ['OPENWAF_RECOVERY_CANDIDATE']).resolve(strict=True))

    @unittest.skipUnless(os.environ.get('OPENWAF_RECOVERY_COLLECTOR'),'requires the exact packaged Linux collector')
    def test_collector_sigterm_behind_blocked_startup_log_releases_cold_database(self):
        binary=Path(os.environ['OPENWAF_RECOVERY_COLLECTOR']).resolve(strict=True)
        self.exercise(binary,collector=True)

    def exercise(self,binary,collector=False):
        for attempt in range(3):
            with self.subTest(attempt=attempt),tempfile.TemporaryDirectory(prefix='jiro-startup-signal-') as directory:
                root=Path(directory)
                listener=socket.socket();listener.bind(('127.0.0.1',0))
                port=listener.getsockname()[1];listener.close()
                read,write=os.pipe();os.set_blocking(write,False)
                try:
                    while True:os.write(write,b'x'*4096)
                except BlockingIOError:pass
                os.set_blocking(write,True)
                token=secrets.token_hex(32)
                env={k:v for k,v in os.environ.items() if not k.startswith('OPENWAF_')}
                env['OPENWAF_ADMIN_TOKEN']=token
                env['OPENWAF_COLLECTOR_TOKEN']=token
                arguments=([f'-listen=127.0.0.1:{port}',f'-db={root}/events.db'] if collector else
                    ['-listen=127.0.0.1:0',f'-admin=127.0.0.1:{port}',f'-config={root}/policy.json',f'-event-db={root}/events.db'])
                process=subprocess.Popen([str(binary),*arguments],
                    env=env,stdout=subprocess.DEVNULL,stderr=write)
                os.close(write)
                thread=None
                try:
                    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    deadline=time.monotonic()+20;ready=False
                    while time.monotonic()<deadline:
                        try:
                            request=urllib.request.Request(f'http://127.0.0.1:{port}/api/v1/health',
                                headers={'Authorization':'Bearer '+token})
                            with opener.open(request,timeout=.2):ready=True;break
                        except urllib.error.HTTPError:ready=True;break
                        except OSError:time.sleep(.01)
                    self.assertTrue(ready,'listener did not become ready behind blocked startup logging')
                    process.send_signal(signal.SIGTERM)
                    # Leave startup logging blocked while the signal arrives.
                    time.sleep(.05)
                    def drain():
                        while os.read(read,65536):pass
                    thread=threading.Thread(target=drain,daemon=True);thread.start()
                    self.assertEqual(process.wait(timeout=10),0,'readiness-time SIGTERM bypassed graceful cleanup')
                    journal=root/'events.db-journal'
                    self.assertFalse(journal.exists() and journal.stat().st_size,
                        'clean termination left a journal that blocks strict backup')
                    with closing(sqlite3.connect(f'file:{root}/events.db?mode=ro',uri=True)) as db:
                        self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
                        table='collected_events' if collector else 'events'
                        self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
                finally:
                    if process.poll() is None:process.kill();process.wait()
                    if thread:thread.join(timeout=2)
                    os.close(read)


if __name__=='__main__':unittest.main()
