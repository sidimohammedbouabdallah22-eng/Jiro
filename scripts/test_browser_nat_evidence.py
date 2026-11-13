"""Browser evidence validity and owned-lab shutdown regression checks."""
import importlib.util
import contextlib
import io
import json
import subprocess
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from joint_business_lab import Lab

spec = importlib.util.spec_from_file_location('browser_check', Path(__file__).with_name('check-browser-nat-evidence.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class BrowserEvidenceTests(unittest.TestCase):
    def test_publication_proof_rejects_missing_or_impossible_timing(self):
        import copy
        digest='a'*64
        publication=dict(wave=0,started_ms=10,serialization_ms=1,write_ms=2,finished_ms=13,bytes=10,sha256=digest)
        browser=dict(profile='test',publication_version=1,publications=[publication],
                     waves=[dict(started_ms=0,elapsed_ms=10)],work_elapsed_ms=14,browser_close_ms=2)
        final=dict(publication,wave=-1,started_ms=16,finished_ms=19)
        metadata=dict(schema=1,profile='test',report_sha256=digest,final=final)
        self.assertEqual(checker.publication_proof(browser,metadata,digest),19)
        mutations=[lambda b,m:b.pop('publication_version'),lambda b,m:b.update(publications=[]),
            lambda b,m:m.update(report_sha256='b'*64),
            lambda b,m:b['publications'][0].update(write_ms=float('nan')),
            lambda b,m:b['publications'][0].update(started_ms=9,finished_ms=12),
            lambda b,m:m['final'].update(started_ms=15,finished_ms=18),
            lambda b,m:b['publications'][0].update(bytes=True)]
        for mutate in mutations:
            b,m=copy.deepcopy(browser),copy.deepcopy(metadata);mutate(b,m)
            with self.assertRaises((AssertionError,KeyError)):checker.publication_proof(b,m,digest)

    def test_io_trace_rejects_missing_and_regressing_process_counters(self):
        import copy
        values={key:10 for key in ['rchar','wchar','syscr','syscw','read_bytes','write_bytes','cancelled_write_bytes']}
        process=dict(pid=1,start_ticks=2,io=dict(available=True,counters=values))
        sample=dict(io_schema=1,processes=dict(gateway=process,collector=copy.deepcopy(process)),
                    containers={},cgroup_io={},gateway_io=dict(available=True,counters={}))
        checker.io_proof([sample,copy.deepcopy(sample)])
        for missing in [False,True]:
            changed=copy.deepcopy(sample)
            if missing:changed['processes']['gateway']['io']=dict(available=False,reason='unreadable')
            else:changed['processes']['gateway']['io']['counters']['write_bytes']=9
            with self.assertRaises(AssertionError):checker.io_proof([sample,changed])

    def test_extended_schedule_is_bounded_and_independently_reconstructed(self):
        spec=importlib.util.spec_from_file_location('duration_runner',Path(__file__).with_name('qualify-browser-nat.py'))
        runner=importlib.util.module_from_spec(spec);spec.loader.exec_module(runner)
        schedule=runner.endurance_schedule(900,1800,True)
        report=dict(endurance_schedule=schedule)
        expected=[60,900,900,900,1800]
        names=['nat-baseline','nat-erp-abuse','nat-shop-abuse','nat-both-abuse','nat-shared-abuse']
        self.assertEqual([checker.schedule_seconds(report,name) for name in names],expected)
        self.assertEqual(sum(expected),4560)
        self.assertEqual(runner.browser_deadline(1800),1920)
        self.assertEqual(runner.browser_deadline(60),900)
        self.assertIsNone(runner.endurance_schedule(0))
        self.assertIsNone(checker.schedule_seconds({},'nat-baseline'))
        for arguments in [(900,0,False),(1801,0,True),(1800,3660,True),(60,61,True),(0,60,False),(0,0,True),(True,0,True)]:
            with self.assertRaises(ValueError):runner.endurance_schedule(*arguments)
        for key,value in [('external_seconds',1860),('shared_seconds',3660),('baseline_seconds',120),('extended',1)]:
            changed=dict(schedule);changed[key]=value
            with self.assertRaises(AssertionError):checker.schedule_seconds(dict(endurance_schedule=changed),'nat-shared-abuse')

    def test_persistence_failure_does_not_masquerade_as_an_undrained_queue(self):
        for counter in ['event_persistence_errors','queue_dropped','write_failed','ingest_timeouts']:
            storage=dict(healthy=False,pending_writes=0,queue_dropped=0,write_failed=0,ingest_timeouts=0,
                         export=dict(healthy=True,pending_records=0))
            status=dict(summary=dict(event_persistence_errors=0),storage=storage,
                        resources=dict(active=0,pending_admissions=0,reserved_buffer_bytes=0))
            if counter=='event_persistence_errors':status['summary'][counter]=1
            else:storage[counter]=1
            lab=Lab.__new__(Lab);lab.admin=Mock(return_value=status)
            with patch('joint_business_lab.time.sleep') as wait,self.assertRaisesRegex(AssertionError,'security event persistence failed'):
                lab.drain()
            wait.assert_not_called();lab.admin.assert_called_once_with('status')

    def test_recovered_export_retry_is_not_an_ingest_failure(self):
        import copy
        status=dict(summary=dict(event_persistence_errors=0),
            storage=dict(healthy=True,pending_writes=0,queue_dropped=0,write_failed=0,ingest_timeouts=0,
                         export=dict(healthy=True,pending_records=0,failures=1)),
            resources=dict(active=0,pending_admissions=0,reserved_buffer_bytes=0))
        waiting=copy.deepcopy(status);waiting['storage']['export'].update(healthy=False,pending_records=1)
        lab=Lab.__new__(Lab);lab.admin=Mock(side_effect=[waiting,status])
        with patch('joint_business_lab.time.sleep') as wait:self.assertEqual(lab.drain(),status)
        wait.assert_called_once()

    def test_later_phase_samples_cannot_fill_an_incomplete_resource_window(self):
        raw = '\n'.join(json.dumps(dict(monotonic=i, cpus=4, processes={}, containers={},
            host_cpu_ticks=[i+1]*8,host_available_kib=1024)) for i in range(122))
        phase = dict(seconds=120,guest_begin=dict(monotonic=0),guest_end=dict(monotonic=90))
        windows = checker.phase_windows(raw,phase)
        self.assertIsNotNone(windows[0]['resources'])
        self.assertIsNone(windows[1]['resources'])

    def test_shutdown_error_still_saves_failed_cleanup_state(self):
        lab=Lab.__new__(Lab)
        lab.attempted=False
        lab.tunnel=None
        lab.report=dict(passed=True)
        lab.out=Path('synthetic-output')
        lab.save=Mock()
        lab.shutdown=Mock(side_effect=RuntimeError('synthetic shutdown failure'))
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError,'synthetic shutdown failure'):
                lab.close()
        lab.save.assert_called_once()
        self.assertFalse(lab.report['passed'])

    def test_failed_runner_retains_completed_file_manifest(self):
        spec=importlib.util.spec_from_file_location('browser_phase_test',
            Path(__file__).with_name('qualify-browser-nat.py'))
        qualifier=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(qualifier)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source=root/'tools/application-check/browser-nat.cjs'
            source.parent.mkdir(parents=True)
            source.write_bytes(b'synthetic frozen browser source')
            flow=dict(name='completed-file.csv',committed=True,exact=True)
            lab=SimpleNamespace(repo=root,out=root,files=[],records=[],browser_fixture={},
                report=dict(browser_source_sha256=checker.sha(source.read_bytes())),
                fixture=dict(prestashop=dict(routes=dict(product='http://shop.test/product'))),
                admin=Mock(return_value=dict(applications=[])),drain=Mock(return_value={}),
                guest=Mock(return_value=dict(monotonic=0,time=0)),save=Mock())

            def runner(arguments, **options):
                Path(arguments[-1]).write_text(json.dumps(
                    dict(initial_uploads=[flow],waves=[])))
                return SimpleNamespace(stdout='',stderr='synthetic failure',returncode=1)

            with patch.object(qualifier.subprocess,'run',side_effect=runner), patch.object(
                    qualifier.fair.abuse,'body_bytes',return_value=b'body'):
                with self.assertRaisesRegex(AssertionError,'browser harness failed'):
                    qualifier.phase(lab,[],'failed-profile',{},True,1)
            self.assertEqual(lab.files,[flow])
            self.assertEqual(json.loads((root/'files.json').read_text()),[flow])

    def test_optional_journal_timeout_keeps_primary_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Lab.__new__(Lab)
            lab.out = Path(directory)
            lab.tag = '12345678'
            lab.ssh = ['synthetic-ssh']
            lab.scp = ['synthetic-scp']
            lab.root = '/synthetic-owned-root'
            lab.report = {}
            payloads = {'databases.tar':b'databases','resources.jsonl':b'resources'}
            capture = {'sha256':checker.sha(payloads['databases.tar']),
                       'resources_sha256':checker.sha(payloads['resources.jsonl'])}
            lab.guest = Mock(return_value=capture)

            def run(arguments, **options):
                if arguments[0] == 'synthetic-ssh':
                    raise subprocess.TimeoutExpired(arguments,30)
                destination = Path(arguments[-1])
                destination.write_bytes(payloads[destination.name])

            lab.run = Mock(side_effect=run)
            lab.capture()
            lab.guest.assert_called_once_with('capture')
            self.assertEqual(lab.report['gateway_journal_error'],'TimeoutExpired')
            self.assertEqual(lab.report['capture'],capture)

    def test_invalidated_run_cannot_be_qualified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'measurement-invalid.json').write_text('{"reason":"source changed during measurement"}')
            with self.assertRaisesRegex(AssertionError, 'measurement invalidated'):
                checker.check(root/'result.json', root/'candidate.tar.gz')

    def test_forced_shutdown_cannot_be_qualified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'result.json').write_text('{"shutdown_forced":true}')
            with self.assertRaisesRegex(AssertionError, 'forced lab shutdown'):
                checker.check(root/'result.json', root/'candidate.tar.gz')

    def test_stalled_shutdown_powers_off_owned_vm_and_invalidates_run(self):
        lab = Lab.__new__(Lab)
        lab.attempted = True
        lab.report = dict(passed=True,capture={})
        lab.guest = Mock(return_value=dict(restored=True))
        lab.tunnel = None
        lab.ssh = ['synthetic-ssh']
        lab.vbox = 'synthetic-vbox'
        lab.vm = Path('owned-test-vm')
        lab.out = Path('synthetic-output')
        lab.save = Mock()
        state = 'running'

        def run(arguments, **options):
            nonlocal state
            if arguments == ['synthetic-vbox','controlvm','owned-test-vm','poweroff']:
                state = 'poweroff'

        lab.run = Mock(side_effect=run)
        lab.info = lambda: 'VMState="'+state+'"'
        with patch('joint_business_lab.time.sleep'), contextlib.redirect_stdout(io.StringIO()):
            lab.close()
        lab.run.assert_any_call(['synthetic-vbox','controlvm','owned-test-vm','poweroff'])
        self.assertTrue(lab.report['shutdown_forced'])
        self.assertTrue(lab.report['vm_powered_off'])
        self.assertFalse(lab.report['passed'])
        lab.save.assert_called_once()


if __name__ == '__main__':
    unittest.main()
