import importlib.util
import copy
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('network_qualification',Path(__file__).with_name('qualify-reference-network.py'))
network=importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


class LinkRestoration(unittest.TestCase):
    def test_recovery_requires_fresh_same_boot_samples_and_delivery(self):
        baseline=dict(guest=dict(boot_id='original'))
        good=dict(healthy=True,heartbeat_sent=True,vm_running=True,observed_at=140,
            guest=dict(boot_id='original',last_sample_at=130,watchdog_polls=dict(alerts=130,supervisor=135)))
        self.assertTrue(network.recovered(baseline,good,120,150))
        mutations=[lambda s:s.update(healthy=False),lambda s:s.update(heartbeat_sent=False),
            lambda s:s.update(vm_running=False),lambda s:s.update(observed_at=119),
            lambda s:s.update(observed_at=151),lambda s:s['guest'].update(boot_id='rebooted'),
            lambda s:s['guest'].update(last_sample_at=119),lambda s:s['guest'].update(watchdog_polls={}),
            lambda s:s['guest']['watchdog_polls'].update(alerts=119)]
        for mutation in mutations:
            status=copy.deepcopy(good);mutation(status)
            self.assertFalse(network.recovered(baseline,status,120,150))
        self.assertFalse(network.recovered(baseline,good,120,300))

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
