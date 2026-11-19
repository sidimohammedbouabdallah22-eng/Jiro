import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('network_qualification',Path(__file__).with_name('qualify-reference-network.py'))
network=importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


class LinkRestoration(unittest.TestCase):
    def test_running_and_paused_restore_by_uuid(self):
        for state in ['running','paused']:
            with self.subTest(state=state), patch.object(network.monitor,'virtual_machine',return_value=state), patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0)) as command:
                network.restore_link()
                self.assertEqual(command.call_args.args[0],[network.monitor.VBOX,'controlvm',network.monitor.VM_UUID,'setlinkstate1','on'])

    def test_stopped_and_aborted_restore_before_next_boot(self):
        for state in ['poweroff','aborted']:
            with self.subTest(state=state), patch.object(network.monitor,'virtual_machine',return_value=state), patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0)) as command:
                network.restore_link()
                self.assertEqual(command.call_args.args[0],[network.monitor.VBOX,'modifyvm',network.monitor.VM_UUID,'--cableconnected1','on'])

    def test_unknown_state_and_identity_failure_do_not_mutate(self):
        with patch.object(network.monitor,'virtual_machine',return_value='restoring'),patch.object(network.monitor,'command') as command:
            with self.assertRaises(RuntimeError):network.restore_link()
            command.assert_not_called()
        with patch.object(network.monitor,'virtual_machine',side_effect=RuntimeError('identity mismatch')),patch.object(network.monitor,'command') as command:
            with self.assertRaises(RuntimeError):network.restore_link()
            command.assert_not_called()


if __name__=='__main__':
    unittest.main()
