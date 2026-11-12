"""Owned-VM deadlines, serial failure detection and narrowly scoped cleanup."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from owned_vm_watch import GuestKernelPanic, OwnedVMWatch, SerialWatch, acquire_lease, parse_info, watched_run


class OwnedVMWatchTests(unittest.TestCase):
    def test_diagnostic_refuses_optimized_python_before_help(self):
        result=subprocess.run([sys.executable,'-O',str(Path(__file__).with_name('diagnose-owned-vm.py')),'--help'],capture_output=True,text=True,timeout=15)
        self.assertNotEqual(result.returncode,0);self.assertIn('requires assertions',result.stderr)

    def test_vbox_raw_uart_and_escaped_config_paths(self):
        values=parse_info('CfgFile="C:\\\\Users\\\\lab\\\\vm.vbox"\nuartmode1="file,C:\\Users\\lab\\serial.log"\ncpus=2\n')
        self.assertEqual(values['CfgFile'],r'C:\Users\lab\vm.vbox')
        self.assertEqual(values['uartmode1'],r'file,C:\Users\lab\serial.log')
        self.assertEqual(values['cpus'],'2')

    def test_fragmented_panic_is_detected_and_latched(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'serial.log';path.write_bytes(b'kernel warning only\nKernel pan')
            watch=SerialWatch(path);watch.check()
            with path.open('ab') as stream:stream.write(b'ic - not syncing: Fatal exception\n')
            with self.assertRaises(GuestKernelPanic):watch.check()
            path.write_bytes(b'new ordinary text')
            with self.assertRaises(GuestKernelPanic):watch.check()

    def test_truncated_serial_and_nonfatal_warnings(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'serial.log';path.write_bytes(b'x'*1000);watch=SerialWatch(path);watch.check()
            path.write_bytes(b'WARNING: task slow, no panic\n');watch.check()
            self.assertIsNone(watch.failure)

    def test_panic_kills_only_the_started_child(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'serial.log';path.touch();watch=SerialWatch(path)
            timer=threading.Timer(.2,lambda:path.write_bytes(b'Kernel panic - not syncing: owned synthetic fixture'))
            children=[];original=subprocess.Popen
            def launch(*args,**kwargs):
                child=original(*args,**kwargs);children.append(child);return child
            timer.start()
            try:
                with patch('owned_vm_watch.subprocess.Popen',side_effect=launch),self.assertRaises(GuestKernelPanic) as raised:
                    watched_run([sys.executable,'-c','import time;print("before panic",flush=True);time.sleep(30)'],watch,5)
            finally:timer.join()
            self.assertEqual(len(children),1);self.assertIsNotNone(children[0].poll())
            self.assertIn('before panic',raised.exception.output)

    def test_command_deadline_reaps_child(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(subprocess.TimeoutExpired):
                watched_run([sys.executable,'-c','import time;time.sleep(30)'],SerialWatch(Path(directory)/'absent'),.1)

    def test_vm_lease_excludes_second_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'qualification.lock';lease=acquire_lease(path)
            try:
                with self.assertRaises(RuntimeError):acquire_lease(path)
            finally:lease.close()
            acquire_lease(path).close()

    def fixture(self,root,state='poweroff',outside=False):
        vm=root/'artifacts/m2-vms/openwaf-m2-24.04-1234abcd';vm.mkdir(parents=True)
        out=root/'artifacts/probe';out.mkdir();(vm/'result.json').write_text(json.dumps(dict(vm=vm.name)))
        serial=vm/'serial.log';serial.write_bytes(b'Kernel panic - not syncing: previous boot')
        values=dict(UUID='owned-id',CfgFile=str((root if outside else vm)/'vm.vbox'),
            uartmode1='file,'+str(serial),VMState=state,cpus='1',memory='4096')
        return vm,out,values

    def test_previous_boot_is_preserved_before_new_watch(self):
        with tempfile.TemporaryDirectory() as directory:
            vm,out,values=self.fixture(Path(directory))
            with patch.object(OwnedVMWatch,'info',return_value=values):
                guard=OwnedVMWatch(vm,out,'fake-vbox')
            try:
                guard.watch.check()
                self.assertEqual((vm/'serial.log').read_bytes(),b'')
                self.assertIn(b'previous boot',(out/'prior-serial.private.log').read_bytes())
            finally:guard.close()

    def test_diagnostic_refuses_running_vm_without_truncating_log(self):
        with tempfile.TemporaryDirectory() as directory:
            vm,out,values=self.fixture(Path(directory),state='running')
            with patch.object(OwnedVMWatch,'info',return_value=values):
                with self.assertRaises(AssertionError): OwnedVMWatch(vm,out,'fake-vbox',require_poweroff=True)
            self.assertIn(b'previous boot',(vm/'serial.log').read_bytes())

    def test_config_outside_owned_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            vm,out,values=self.fixture(Path(directory),outside=True)
            text='\n'.join(k+'='+json.dumps(v) for k,v in values.items())
            with patch.object(OwnedVMWatch,'raw',return_value=subprocess.CompletedProcess([],0,text,'')):
                with self.assertRaises(AssertionError):OwnedVMWatch(vm,out,'fake-vbox')
            self.assertIn(b'previous boot',(vm/'serial.log').read_bytes())

    def test_lost_ssh_forces_only_validated_owned_vm_off(self):
        with tempfile.TemporaryDirectory() as directory:
            vm,out,values=self.fixture(Path(directory))
            with patch.object(OwnedVMWatch,'info',return_value=values):guard=OwnedVMWatch(vm,out,'fake-vbox')
            states=[dict(values,VMState='running'),dict(values,VMState='running'),dict(values,VMState='poweroff')]
            try:
                with patch.object(guard,'info',side_effect=states),patch.object(guard,'raw') as control,\
                     patch('owned_vm_watch.subprocess.run',side_effect=subprocess.TimeoutExpired('ssh',8)):
                    result=guard.shutdown(['owned-ssh'],grace=0)
                self.assertTrue(result['forced_poweroff'] and result['vm_powered_off'])
                control.assert_called_once_with('controlvm',vm.name,'poweroff',timeout=30)
            finally:guard.close()


if __name__=='__main__':unittest.main()
