import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import uuid

spec=importlib.util.spec_from_file_location('physical',Path(__file__).with_name('qualify-reference-physical-network.py'))
physical=importlib.util.module_from_spec(spec)
spec.loader.exec_module(physical)


class PhysicalNetworkEvidence(unittest.TestCase):
    def fixture(self):
        baseline=dict(guest=dict(boot_id='original'))
        status=dict(healthy=True,heartbeat_sent=True,vm_running=True,observed_at=140,
            guest=dict(boot_id='original',last_sample_at=135,watchdog_polls=dict(alerts=135,supervisor=136),
                checks=dict(services=True,sample=True,lab_scope=True)))
        return baseline,status

    def test_outage_requires_adapter_disconnect_and_failed_delivery(self):
        before,status=self.fixture()
        self.assertFalse(physical.outage_observed(before,status,'Disconnected',150))
        status['heartbeat_sent']=False
        self.assertTrue(physical.outage_observed(before,status,'Disconnected',150))
        for adapter in ['Up','Unknown']:
            self.assertFalse(physical.outage_observed(before,status,adapter,150))
        self.assertFalse(physical.outage_observed(before,status,'Disconnected',300))
        status['guest']['checks']['sample']=False
        self.assertFalse(physical.outage_observed(before,status,'Disconnected',150))

    def test_recovery_requires_delivery_and_post_restore_evidence(self):
        before,status=self.fixture()
        self.assertTrue(physical.recovered(before,status,'Up',130,150))
        for mutate in [lambda s:s.update(healthy=False),lambda s:s.update(heartbeat_sent=False),
            lambda s:s.update(vm_running=False),lambda s:s.update(observed_at=129),
            lambda s:s['guest'].update(boot_id='rebooted'),lambda s:s['guest'].update(last_sample_at=129),
            lambda s:s['guest'].update(watchdog_polls={}),lambda s:s['guest']['watchdog_polls'].update(alerts=129)]:
            value=copy.deepcopy(status);mutate(value)
            self.assertFalse(physical.recovered(before,value,'Up',130,150))
        self.assertFalse(physical.recovered(before,status,'Disconnected',130,150))

    def test_adapter_observation_uses_exact_guid_without_network_mutation(self):
        identity=uuid.UUID('12345678-1234-1234-1234-123456789abc')
        result=SimpleNamespace(returncode=0,stdout='[{"InterfaceGuid":"{12345678-1234-1234-1234-123456789abc}","Status":"Up"}]')
        with patch.object(physical.monitor,'command',return_value=result) as command:
            self.assertEqual(physical.adapter_status(identity),'Up')
            self.assertIn('Get-NetAdapter',command.call_args.args[0][-1])
            self.assertNotIn('Set-',command.call_args.args[0][-1])
        with patch.object(physical.monitor,'command',return_value=SimpleNamespace(returncode=0,stdout='[]')):
            with self.assertRaises(RuntimeError):physical.adapter_status(identity)


if __name__=='__main__':unittest.main()
