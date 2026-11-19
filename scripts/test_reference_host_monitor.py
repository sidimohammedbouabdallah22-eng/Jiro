import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import reference_host_monitor as monitor


class HeartbeatGating(unittest.TestCase):
    def check_tick(self,guest,free=10<<30,paused=False):
        with patch.object(monitor,'virtual_machine',return_value='running'), \
             patch.object(monitor.shutil,'disk_usage',return_value=SimpleNamespace(free=free)), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=0,stdout=json.dumps(guest))), \
             patch.object(monitor.Path,'exists',lambda path: paused if path.name=='pause-heartbeat' else True), \
             patch.object(monitor,'heartbeat',return_value=True) as send:
            result=monitor.tick()
            return result,send.call_count

    def test_healthy_observation_sends(self):
        result,calls=self.check_tick({'healthy':True})
        self.assertTrue(result['heartbeat_sent'])
        self.assertEqual(calls,1)

    def test_failed_observation_withholds(self):
        result,calls=self.check_tick({'healthy':False})
        self.assertFalse(result['healthy'])
        self.assertEqual(calls,0)

    def test_disk_floor_withholds(self):
        result,calls=self.check_tick({'healthy':True},free=4<<30)
        self.assertFalse(result['healthy'])
        self.assertEqual(calls,0)

    def test_controlled_pause_withholds(self):
        result,calls=self.check_tick({'healthy':True},paused=True)
        self.assertTrue(result['healthy'])
        self.assertFalse(result['heartbeat_sent'])
        self.assertEqual(calls,0)

    def test_vm_offline_withholds(self):
        with patch.object(monitor,'virtual_machine',return_value='poweroff'), \
             patch.object(monitor,'heartbeat') as send:
            self.assertFalse(monitor.tick()['healthy'])
            send.assert_not_called()

    def test_target_restriction(self):
        with patch.object(monitor.Path,'read_text',return_value='https://example.invalid/secret'), \
             patch.object(monitor.urllib.request,'build_opener') as opener:
            with self.assertRaises(ValueError):
                monitor.heartbeat()
            opener.assert_not_called()


class StartupRecovery(unittest.TestCase):
    def startup(self,state,free=10<<30,enabled=True,returncode=0):
        with patch.object(monitor.Path,'exists',return_value=enabled), \
             patch.object(monitor.Path,'touch'),patch.object(monitor.Path,'unlink'), \
             patch.object(monitor,'virtual_machine',side_effect=[state,'running']) as inspect, \
             patch.object(monitor.shutil,'disk_usage',return_value=SimpleNamespace(free=free)), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=returncode)) as command:
            result=monitor.start_owned_vm()
            return result,command.call_args_list,inspect.call_count

    def test_saved_vm_resumes(self):
        with patch.object(monitor.Path,'exists',return_value=True), \
             patch.object(monitor.Path,'touch') as pending, \
             patch.object(monitor,'virtual_machine',return_value='saved'), \
             patch.object(monitor.shutil,'disk_usage',return_value=SimpleNamespace(free=10<<30)), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=0)) as command, \
             patch.object(monitor,'cold_start_resumed_guest',return_value={'action':'cold_started_after_resume'}) as cold_start:
            self.assertEqual(monitor.start_owned_vm()['action'],'cold_started_after_resume')
            pending.assert_called_once()
            cold_start.assert_called_once_with('saved')
            self.assertEqual(command.call_args.args[0],[monitor.VBOX,'startvm',monitor.VM,'--type','headless'])

    def test_powered_off_vm_starts(self):
        result,calls,_=self.startup('poweroff')
        self.assertEqual(result['action'],'started')
        self.assertEqual(len(calls),1)

    def test_aborted_vm_cold_starts_and_clears_stale_marker(self):
        with patch.object(monitor.Path,'exists',return_value=True), \
             patch.object(monitor.Path,'unlink') as clear, \
             patch.object(monitor,'virtual_machine',side_effect=['aborted','running']), \
             patch.object(monitor.shutil,'disk_usage',return_value=SimpleNamespace(free=10<<30)), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=0)) as command, \
             patch.object(monitor,'cold_start_resumed_guest') as resume:
            result=monitor.start_owned_vm()
        self.assertEqual(result['action'],'started')
        self.assertEqual(result['state_before'],'aborted')
        self.assertEqual(command.call_args.args[0],[monitor.VBOX,'startvm',monitor.VM,'--type','headless'])
        clear.assert_called_once_with(missing_ok=True)
        resume.assert_not_called()

    def test_failed_aborted_start_keeps_marker(self):
        with patch.object(monitor.Path,'unlink') as clear:
            with self.assertRaisesRegex(RuntimeError,'owned_vm_start_failed'):
                self.startup('aborted',returncode=1)
        clear.assert_not_called()

    def test_running_and_paused_vm_are_preserved(self):
        for state in ('running','paused','starting','restoring'):
            with self.subTest(state=state):
                with patch.object(monitor.Path,'exists',lambda path: path.name=='enabled'):
                    with patch.object(monitor,'virtual_machine',return_value=state),patch.object(monitor,'command') as command:
                        result=monitor.start_owned_vm()
                        calls=command.call_args_list
                self.assertEqual(result['action'],'unchanged')
                self.assertEqual(calls,[])

    def test_disabled_observation_does_not_start(self):
        result,calls,inspections=self.startup('saved',enabled=False)
        self.assertEqual(result['action'],'disabled')
        self.assertEqual(calls,[])
        self.assertEqual(inspections,0)

    def test_low_disk_prevents_resume(self):
        result,calls,_=self.startup('saved',free=4<<30)
        self.assertEqual(result['action'],'disk_floor')
        self.assertEqual(calls,[])

    def test_failed_start_is_reported(self):
        with self.assertRaisesRegex(RuntimeError,'owned_vm_start_failed'):
            self.startup('saved',returncode=1)

    def test_vm_identity_mismatch_prevents_start(self):
        with patch.object(monitor.Path,'exists',return_value=True), \
             patch.object(monitor,'virtual_machine',side_effect=RuntimeError('owned_vm_identity_mismatch')), \
             patch.object(monitor,'command') as command:
            with self.assertRaisesRegex(RuntimeError,'owned_vm_identity_mismatch'):
                monitor.start_owned_vm()
            command.assert_not_called()

    def test_cold_start_waits_for_clean_shutdown(self):
        with patch.object(monitor,'virtual_machine',side_effect=['running','poweroff','running']), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=0)) as command, \
             patch.object(monitor.time,'sleep'),patch.object(monitor.Path,'unlink') as clear:
            result=monitor.cold_start_resumed_guest('saved')
            self.assertTrue(result['graceful_guest_shutdown'])
            self.assertIn('sudo systemctl poweroff',command.call_args_list[0].args[0][-1])
            self.assertEqual(command.call_args_list[1].args[0],[monitor.VBOX,'startvm',monitor.VM,'--type','headless'])
            clear.assert_called_once()

    def test_failed_clean_shutdown_keeps_retry_marker(self):
        with patch.object(monitor,'virtual_machine',return_value='running'), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=1)), \
             patch.object(monitor.Path,'unlink') as clear:
            with self.assertRaisesRegex(RuntimeError,'owned_guest_shutdown_failed'):
                monitor.cold_start_resumed_guest('saved')
            clear.assert_not_called()

    def test_pending_running_resume_retries_clean_shutdown(self):
        with patch.object(monitor.Path,'exists',return_value=True), \
             patch.object(monitor,'virtual_machine',return_value='running'), \
             patch.object(monitor.shutil,'disk_usage',return_value=SimpleNamespace(free=10<<30)), \
             patch.object(monitor,'cold_start_resumed_guest',return_value={'action':'cold_started_after_resume'}) as recover:
            self.assertEqual(monitor.start_owned_vm()['action'],'cold_started_after_resume')
            recover.assert_called_once_with('running')

    def test_shutdown_deadline_preserves_retry_marker(self):
        with patch.object(monitor,'virtual_machine',return_value='running'), \
             patch.object(monitor,'command',return_value=SimpleNamespace(returncode=255)), \
             patch.object(monitor.time,'monotonic',side_effect=[0,121]), \
             patch.object(monitor.Path,'unlink') as clear:
            with self.assertRaisesRegex(RuntimeError,'owned_guest_shutdown_deadline'):
                monitor.cold_start_resumed_guest('saved')
            clear.assert_not_called()


if __name__=='__main__':
    unittest.main()
