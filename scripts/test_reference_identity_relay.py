import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('identity_relay', Path(__file__).with_name('reference_identity_relay.py'))
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)


def fixture(address='172.20.0.3'):
    return dict(Config=dict(Labels={'jiro.identity':'owned-reference'}), State=dict(Running=True),
        NetworkSettings=dict(Networks={'identity-net':dict(IPAddress=address)}))


class IdentityRelay(unittest.TestCase):
    def test_restarted_container_address(self):
        self.assertEqual(relay.identity_address(fixture(), 'identity-net', 'owned-reference'), '172.20.0.3')
        self.assertEqual(relay.identity_address(fixture('172.20.0.2'), 'identity-net', 'owned-reference'), '172.20.0.2')

    def test_invalid_endpoint_rejected(self):
        changes = [
            lambda row: row['Config']['Labels'].update({'jiro.identity':'other-owner'}),
            lambda row: row['State'].update(Running=False),
            lambda row: row['NetworkSettings'].update(Networks={}),
            lambda row: row['NetworkSettings']['Networks'].update({'other-net':dict(IPAddress='172.21.0.2')}),
        ]
        for change in changes:
            row = fixture()
            change(row)
            with self.assertRaises(ValueError):
                relay.identity_address(row, 'identity-net', 'owned-reference')
        for address in ['8.8.8.8', '127.0.0.1', '169.254.0.1', '0.0.0.0', '240.0.0.1', '224.0.0.1', '::1', '']:
            with self.subTest(address=address), self.assertRaises(ValueError):
                relay.identity_address(fixture(address), 'identity-net', 'owned-reference')

    def test_unit_target_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'identity.service'
            original = '[Service]\nDynamicUser=yes\nMemoryMax=64M\nExecStart=/usr/bin/socat TCP-LISTEN:32821,bind=127.0.0.1,reuseaddr,fork,max-children=32 TCP:172.20.0.3:8443\n'
            path.write_text(original)
            mode = path.stat().st_mode & 0o777
            relay.refresh_unit(path, '172.20.0.2')
            self.assertEqual(path.read_text(), original.replace('172.20.0.3', '172.20.0.2'))
            self.assertEqual(list(Path(directory).iterdir()), [path])
            if os.name == 'posix':
                self.assertEqual(path.stat().st_mode & 0o777, mode)

    def test_unexpected_unit_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'other.service'
            original = '[Service]\nExecStart=/usr/bin/sleep 60\n'
            path.write_text(original)
            with self.assertRaises(ValueError):
                relay.refresh_unit(path, '172.20.0.2')
            self.assertEqual(path.read_text(), original)

    def test_ownership_checked_before_start(self):
        with tempfile.TemporaryDirectory() as directory:
            active = Path(directory)/'active.json'
            active.write_text(json.dumps(dict(identity_containers=dict(db='database',idp='provider'),identity_network='identity-net')))
            raw = json.dumps([fixture()]).encode()
            with mock.patch.object(relay.subprocess,'check_output',return_value=raw), mock.patch.object(relay.subprocess,'run') as command:
                with self.assertRaises(ValueError):
                    relay.prepare(active,Path(directory)/'unit.service','different-owner')
                command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
