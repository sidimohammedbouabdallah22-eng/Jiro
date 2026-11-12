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
