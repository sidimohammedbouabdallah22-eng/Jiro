"""Keep qualification fixture replacement confined to owned service identities."""
import json
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

if os.name == 'nt':
    # Only the path/service validator runs here. Guest account operations are
    # exercised by the native Linux drill.
    with patch.dict(sys.modules, pwd=Mock()):
        import m2_guest
else:
    import m2_guest


class OperationalFixtureTests(unittest.TestCase):
    def test_precut_oracle_paginates_and_rejects_nonprogressing_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'policy.json.audit.jsonl').write_text('{"id":"audit"}\n')
            pages=[dict(items=[dict(id='new',sequence=10)],has_more=True,next_before=10),
                dict(items=[dict(id='old',sequence=3)],has_more=False)]
            def api(f,path):
                if path.startswith('events/search'):return pages.pop(0)
                return dict(revision=2)
            with patch.object(m2_guest,'wait_ready'),patch.object(m2_guest,'digest',return_value='digest'),patch.object(m2_guest,'command',return_value='123'),patch.object(m2_guest,'api',side_effect=api) as calls:
                result=m2_guest.snapshot(dict(state=str(root)))
                self.assertEqual([e['id'] for e in result['events']],['new','old'])
                self.assertIn('events/search?limit=100&before=10',[c.args[1] for c in calls.call_args_list])
                pages[:]=[dict(items=[],has_more=True,next_before=10),dict(items=[],has_more=True,next_before=10)]
                with self.assertRaisesRegex(RuntimeError,'non-progressing'):
                    m2_guest.snapshot(dict(state=str(root)))

    def test_precut_snapshot_uses_api_without_stopping_or_opening_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'policy.json.audit.jsonl').write_text('{"id":"audit","hash":"abcd"}\n')
            fixture=dict(state=str(root))
            event=dict(id='event',sequence=9,path='/café?q=<x>',occurrences=2)
            def api(f,path):
                if path.startswith('events/search'):return dict(items=[event])
                return dict(revision=2)
            with patch.object(m2_guest,'wait_ready'),patch.object(m2_guest,'api',side_effect=api),patch.object(m2_guest,'digest',return_value='digest'),patch.object(m2_guest,'command',return_value='123') as command,patch.object(m2_guest.sqlite3,'connect',side_effect=AssertionError('live SQLite read forbidden')):
                result=m2_guest.snapshot(fixture)
            self.assertEqual(result['event_oracle_format'],'canonical-api-v1')
            self.assertEqual(result['events'][0]['sha256'],m2_guest.canonical_event_hash(dict(event,sequence=0)))
            self.assertTrue(all(call.args[0][:2]==['systemctl','show'] for call in command.call_args_list))

    def test_failed_postcut_sql_verification_restarts_receivers_and_gateway(self):
        fixture=dict(state='/owned/state',receiver='/owned/receiver',audit_receiver='/owned/audit',events_unit='events',audit_unit='audit')
        snapshot=dict(policy=dict(revision=2),accounts_sha256='same',status=dict(storage=dict(export=dict(source_id='source'))))
        with patch.object(m2_guest,'snapshot',return_value=snapshot),patch.object(m2_guest,'command') as command,patch.object(m2_guest.sqlite3,'connect',side_effect=RuntimeError('injected cold inspection failure')):
            with self.assertRaisesRegex(RuntimeError,'cold inspection failure'):
                m2_guest.verify(fixture,dict(policy=dict(revision=2),accounts_sha256='same'))
        self.assertEqual(command.call_args_list[0].args[0],['systemctl','stop','openwaf.service'])
        self.assertEqual(command.call_args_list[-1].args[0],['systemctl','start','events','audit','openwaf.service'])

    def test_journal_watcher_requires_hot_magic_not_retained_file_size(self):
        import operational_journal_watch as watcher
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'events.db-journal'
            self.assertFalse(watcher.hot(path))
            path.write_bytes(bytes(4096))
            self.assertFalse(watcher.hot(path))
            path.write_bytes(bytes.fromhex('d9d505f920a163d7')+bytes(4096))
            self.assertTrue(watcher.hot(path))

    def test_fault_tracer_cleanup_escalates_only_its_own_child(self):
        import operational_journal_watch as watcher
        child=Mock()
        child.poll.return_value=None
        child.wait.side_effect=[watcher.subprocess.TimeoutExpired('owned strace',2),0]
        watcher.stop_tracer(child)
        child.terminate.assert_called_once_with()
        child.kill.assert_called_once_with()
        self.assertEqual(child.wait.call_count,2)

    def test_freeze_proof_requires_every_gateway_thread_stopped(self):
        import operational_journal_watch as watcher
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for tid,state in [('1','T'),('2','S')]:
                (root/tid).mkdir();(root/tid/'status').write_text('State:\t'+state+' (state)\n')
            with patch.object(watcher,'Path',return_value=root):
                self.assertFalse(watcher.frozen(123))
                (root/'2/status').write_text('State:\tt (tracing stop)\n')
                self.assertTrue(watcher.frozen(123))

    def test_prepared_vm_is_eligible_without_claiming_a_previous_pass(self):
        spec = importlib.util.spec_from_file_location('operational_guard', Path(__file__).with_name('qualify-m2-operational.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        vm = Path('openwaf-m2-24.04-1234abcd')
        record = dict(vm=vm.name,passed=False,prepared=True,qualification_performed=False,
            architecture='amd64',release='24.04',memory_mib=2048,cpus=1,
            image_sha256='1'*64,package_sha256='2'*64,provisioner_sha256='3'*64)
        self.assertEqual(module.validate_vm_record(record,vm), 'prepared-only')
        for changes in [dict(qualification_performed=True),dict(prepared=False),
                        dict(image_sha256='missing'),dict(vm='other'),dict(architecture='arm64')]:
            with self.subTest(changes=changes),self.assertRaises(RuntimeError):
                module.validate_vm_record(dict(record,**changes),vm)

    def test_service_override_directory_created_on_first_use(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def local_path(value):
                text = str(value)
                return root / text.lstrip('/') if text.startswith('/etc/systemd/system') else Path(value)
            fixture = dict(state=str(root/'state'), receiver=str(root/'collector.db'),
                audit_receiver=str(root/'audit.db'), units=['backend.service', 'events.service', 'audit.service'],
                events_unit='events.service', audit_unit='audit.service', admin=10001, proxy=10002,
                collector=10003, audit_collector=10004)
            with patch.object(m2_guest, 'Path', side_effect=local_path), patch.object(m2_guest, 'command'):
                m2_guest.set_services(root, fixture, 'current')
            self.assertTrue((root/'etc/systemd/system/openwaf.service.d/99-m2-operational.conf').is_file())

    def fixture(self, kind='fresh', units=None):
        root = '/var/lib/owaf-' + kind + '-1234abcd'
        override = Mock()
        override.read_text.return_value = 'ExecStart=waf-server -config=' + root + '/restored/state/policy.json'
        document = dict(units=units if units is not None else [
            f'openwaf-{kind}-{name}-1234abcd.service' for name in ['backend', 'events', 'audit']])
        return root, override, document

    def resolve(self, kind='fresh', units=None):
        root, override, document = self.fixture(kind, units)
        with patch.object(Path, 'read_text', return_value=json.dumps(document)):
            actual, old = m2_guest.previous_fixture(override)
        self.assertEqual(actual.as_posix(), root)
        self.assertEqual(old, document)

    def test_fresh_host_layout(self):
        self.resolve()

    def test_original_operational_layout(self):
        self.resolve('m2')

    def test_external_path_refused(self):
        override = Mock()
        override.read_text.return_value = '-config=/srv/customer/state/policy.json'
        with self.assertRaises(RuntimeError):
            m2_guest.previous_fixture(override)

    def test_other_fixture_service_refused(self):
        with self.assertRaises(RuntimeError):
            self.resolve(units=['openwaf-fresh-backend-99999999.service',
                'openwaf-fresh-events-1234abcd.service', 'openwaf-fresh-audit-1234abcd.service'])

    def test_other_layout_service_refused(self):
        with self.assertRaises(RuntimeError):
            self.resolve(units=[f'openwaf-m2-{kind}-1234abcd.service'
                for kind in ['backend', 'events', 'audit']])

    def test_duplicate_service_refused(self):
        with self.assertRaises(RuntimeError):
            self.resolve(units=['openwaf-fresh-backend-1234abcd.service'] * 3)


if __name__ == '__main__':
    unittest.main()
