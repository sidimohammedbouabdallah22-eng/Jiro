import importlib.util
import copy
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('network_qualification',Path(__file__).with_name('qualify-reference-network.py'))
network=importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


class LinkRestoration(unittest.TestCase):
    def test_pass_is_published_only_after_cleanup_succeeds(self):
        for cleanup_fails in [False,True]:
            with self.subTest(cleanup_fails=cleanup_fails),tempfile.TemporaryDirectory() as temporary:
                directory=Path(temporary)/'run'
                before=dict(healthy=True,heartbeat_sent=True,observed_at=290,guest=dict(boot_id='original'))
                failed=dict(healthy=False,heartbeat_sent=False,observed_at=300)
                after=dict(healthy=True,heartbeat_sent=True,vm_running=True,observed_at=300,
                    guest=dict(boot_id='original',last_sample_at=300,watchdog_polls=dict(alerts=300,supervisor=300)))
                calls=[]
                def status():
                    calls.append(True)
                    if len(calls)==1:return before
                    if len(calls)==2:
                        (directory/'safety-restored.json').write_text(json.dumps(dict(passed=True,observed_at=300)))
                        return failed
                    return after
                snapshot=dict(mode='nat',cable='on',forwarding={})
                with patch.object(network,'host_status',side_effect=status),patch.object(network,'nat_snapshot',return_value=snapshot),patch.object(network.monitor,'virtual_machine',return_value='running'),patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0)),patch.object(network.subprocess,'Popen') as process,patch.object(network.time,'time',return_value=300),patch.object(network.time,'sleep'),patch.object(network,'restore_link',side_effect=RuntimeError('cleanup failed') if cleanup_fails else None):
                    process.return_value.pid=123
                    if cleanup_fails:
                        with self.assertRaisesRegex(RuntimeError,'cleanup failed'):network.qualify(directory)
                        self.assertFalse((directory/'result.json').exists())
                    else:
                        network.qualify(directory)
                        self.assertTrue(json.loads((directory/'result.json').read_text())['passed'])
                        process.return_value.wait.assert_called_once_with(timeout=10)

    def snapshot_text(self, mode='nat', rules=True):
        return '\n'.join([f'UUID="{network.monitor.VM_UUID}"',f'nic1="{mode}"','cableconnected1="on"',
            *(['Forwarding(0)="ssh,tcp,127.0.0.1,31051,,22"'] if rules else [])])

    def test_nat_snapshot_rejects_changed_identity_rules_and_mode(self):
        valid=self.snapshot_text()
        cases=[valid.replace(network.monitor.VM_UUID,'other'),valid.replace('31051','12345'),
            self.snapshot_text('bridged'),self.snapshot_text(rules=False)]
        for value in cases:
            with patch.object(network.monitor,'virtual_machine',return_value='running'),patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0,stdout=value)):
                with self.assertRaises(RuntimeError):network.nat_snapshot()
        with patch.object(network.monitor,'virtual_machine',return_value='running'),patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0,stdout=self.snapshot_text('null',False))):
            self.assertEqual(network.nat_snapshot()['mode'],'null')

    def test_nat_reattachment_preserves_forwarding_and_verifies_result(self):
        before=dict(mode='null',cable='on');after=dict(mode='nat',cable='on')
        with patch.object(network,'nat_snapshot',side_effect=[before,after]),patch.object(network,'restore_link') as link,patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0)) as command:
            network.restore_nat_backend()
            self.assertEqual(command.call_args.args[0],[network.monitor.VBOX,'controlvm',network.monitor.VM_UUID,'nic1','nat'])
            link.assert_called_once()
        with patch.object(network,'nat_snapshot',side_effect=[before,before]),patch.object(network,'restore_link'),patch.object(network.monitor,'command',return_value=SimpleNamespace(returncode=0)):
            with self.assertRaises(RuntimeError):network.restore_nat_backend()

    def test_nat_reattachment_refuses_unexpected_configuration_before_mutation(self):
        with patch.object(network,'nat_snapshot',side_effect=RuntimeError('unexpected config')),patch.object(network.monitor,'command') as command:
            with self.assertRaises(RuntimeError):network.restore_nat_backend()
            command.assert_not_called()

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
