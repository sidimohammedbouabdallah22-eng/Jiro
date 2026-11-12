"""Keep operator testing on recovery copies and inside the private session root."""
import importlib.util
from pathlib import Path, PurePosixPath
import tempfile
import unittest
from unittest.mock import patch

from m4_manual_guest import cohort

spec=importlib.util.spec_from_file_location('manual_lab',Path(__file__).with_name('manual-business-lab.py'))
manual=importlib.util.module_from_spec(spec);spec.loader.exec_module(manual)


class ManualLabTests(unittest.TestCase):
    def test_stale_pid_reuse_is_not_treated_as_owned_live_process(self):
        session=dict(controller_pid=123,controller_stamp=111,gateway_pid=456,gateway_stamp=222)
        with patch.object(manual,'process_stamp',return_value=333):self.assertFalse(manual.is_active(session))
        with patch.object(manual,'process_stamp',side_effect=lambda pid:111 if pid==123 else None):self.assertTrue(manual.is_active(session))
    def data(self):
        fixture={app:dict(containers={kind:'original-'+app+'-'+kind for kind in ['db','app']}) for app in ['dolibarr','prestashop']}
        restored=dict(applications={app:dict(containers={kind:'owaf-recovery-1234abcd-'+app+'-'+kind for kind in ['db','app']}) for app in fixture})
        return fixture,restored

    def test_only_tag_bound_recovery_copies_are_selected(self):
        fixture,restored=self.data()
        label,names=cohort(PurePosixPath('/var/lib/owaf-joint-1234abcd'),fixture,restored)
        self.assertEqual(label,'owaf-recovery-1234abcd')
        self.assertEqual(len({name for app in names.values() for name in app.values()}),4)
        restored['applications']['dolibarr']['containers']['app']='original-dolibarr-app'
        with self.assertRaises(ValueError):cohort(PurePosixPath('/var/lib/owaf-joint-1234abcd'),fixture,restored)

    def test_source_alias_and_external_root_are_refused(self):
        fixture,restored=self.data()
        fixture['dolibarr']['containers']=restored['applications']['dolibarr']['containers']
        with self.assertRaises(ValueError):cohort(PurePosixPath('/var/lib/owaf-joint-1234abcd'),fixture,restored)
        with self.assertRaises(ValueError):cohort(PurePosixPath('/srv/customer'),fixture,restored)

    def test_session_directory_cannot_escape_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);valid=root/'artifacts/manual-lab-1234abcd';valid.mkdir(parents=True)
            outside=root/'manual-lab-1234abcd';outside.mkdir()
            with patch.object(manual,'REPO',root):
                self.assertEqual(manual.session_path(valid),valid.resolve())
                with self.assertRaises(ValueError):manual.session_path(outside)

    def test_browser_uses_own_profile_and_local_name_mapping(self):
        directory=Path(tempfile.gettempdir()).resolve()/'lab with spaces'
        args=manual.browser_arguments(dict(directory=str(directory),access_file=str(directory/'start.html')))
        self.assertIn('--user-data-dir='+str(directory/'browser-profile'),args)
        self.assertTrue(any('MAP erp.joint.test 127.0.0.1' in arg and 'MAP * ~NOTFOUND' in arg for arg in args))
        self.assertTrue(any('MAP 127.0.0.1 127.0.0.1' in arg for arg in args))
        self.assertIn('--no-proxy-server',args)


if __name__=='__main__':unittest.main()
