import copy
import importlib.util
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location('host_recovery',Path(__file__).with_name('verify-reference-host-recovery.py'))
recovery=importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


class RecoveryReadiness(unittest.TestCase):
    def fixture(self):
        before=dict(status=dict(guest=dict(boot_id='before')))
        after=dict(healthy=True,heartbeat_sent=True,vm_running=True,observed_at=150,
            guest=dict(boot_id='after',last_sample_at=140,watchdog_polls=dict(alerts=140,supervisor=145)))
        return before,after

    def test_fresh_post_boot_status(self):
        before,after=self.fixture()
        self.assertTrue(recovery.ready_after_boot(before,after,100,160))

    def test_stale_or_partial_recovery_rejected(self):
        before,original=self.fixture()
        mutations=[
            lambda value:value.update(healthy=False),
            lambda value:value.update(heartbeat_sent=False),
            lambda value:value.update(vm_running=False),
            lambda value:value.update(observed_at=99),
            lambda value:value.update(observed_at=161),
            lambda value:value['guest'].update(boot_id='before'),
            lambda value:value['guest'].update(last_sample_at=99),
            lambda value:value['guest'].update(watchdog_polls=dict(alerts=150)),
            lambda value:value['guest']['watchdog_polls'].update(supervisor=99),
        ]
        for mutate in mutations:
            after=copy.deepcopy(original)
            mutate(after)
            self.assertFalse(recovery.ready_after_boot(before,after,100,160))
        self.assertFalse(recovery.ready_after_boot(before,original,100,300))


if __name__=='__main__':
    unittest.main()
