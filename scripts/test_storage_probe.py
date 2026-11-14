"""Storage diagnostics must verify writes and refuse unverified busy labs."""
from pathlib import Path
from contextlib import closing
import json
import importlib.util
import sys
import sqlite3
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import storage_probe as probe


class StorageProbeTests(unittest.TestCase):
    def test_sync_trace_requires_a_component_binary(self):
        process=subprocess.run([sys.executable,str(Path(__file__).with_name('diagnose-owned-storage.py')),
            '--manifest','missing-fixture.json','--component-trace-sync'],capture_output=True,text=True)
        self.assertNotEqual(process.returncode,0)
        self.assertIn('component_binary_required',process.stderr)

    def test_paired_arrival_experiment_requires_a_component_binary(self):
        process=subprocess.run([sys.executable,str(Path(__file__).with_name('diagnose-owned-storage.py')),
            '--manifest','missing-fixture.json','--component-arrival-pattern','paired'],capture_output=True,text=True)
        self.assertNotEqual(process.returncode,0)
        self.assertIn('component_binary_required',process.stderr)

    def test_component_pressure_cannot_start_without_a_component_binary(self):
        process=subprocess.run([sys.executable,str(Path(__file__).with_name('diagnose-owned-storage.py')),
            '--manifest','missing-fixture.json','--component-io-pressure'],capture_output=True,text=True)
        self.assertNotEqual(process.returncode,0)
        self.assertIn('component_binary_required',process.stderr)

    def test_real_sync_sqlite_and_artifact_writes_are_verified_without_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'new-probe';result=probe.probe(root,operations=2,artifact_writes=1)
            self.assertTrue(result['completed']);self.assertFalse(result['qualification_performed'])
            self.assertFalse(result['platform_stability_qualified']);self.assertFalse(result['capacity_qualification'])
            self.assertEqual((root/'fsync.bin').stat().st_size,2*4096)
            for mode in ['delete','wal']:
                with closing(sqlite3.connect(root/('probe-'+mode+'.db'))) as db:
                    self.assertEqual(db.execute('SELECT count(*),sum(length(data)) FROM payloads').fetchone(),(2,8192))
            self.assertEqual(result['fsync']['operations'],2)
            self.assertEqual(result['sqlite_full_wal']['operations'],2)
            self.assertEqual(result['sqlite_full_delete']['operations'],2)
            self.assertEqual((root/'artifact.json').stat().st_size,result['artifact_bytes'])

    def test_existing_directory_and_invalid_counts_cannot_modify_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);sentinel=root/'keep';sentinel.write_bytes(b'preserve')
            with self.assertRaises(ValueError):probe.probe(root)
            for count in [0,129,True,-1]:
                with self.assertRaises(ValueError):probe.probe(root/'new',operations=count)
            self.assertEqual(sentinel.read_bytes(),b'preserve');self.assertFalse((root/'new').exists())

    def test_failed_fsync_cannot_produce_a_successful_measurement(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'new'
            with patch.object(probe.os,'fsync',side_effect=OSError('synthetic flush failure')):
                with self.assertRaises(OSError):probe.probe(root,operations=1,artifact_writes=0)
            self.assertFalse((root/'probe-delete.db').exists());self.assertFalse((root/'result.json').exists())
            self.assertFalse((root/'artifact.json').exists())

    def test_busy_or_unverified_linux_lab_is_rejected(self):
        identity='a'*32;marker=json.dumps(dict(lab_id=identity,scope='owned-jiro-m4-lab'))
        with patch.object(probe,'os',SimpleNamespace(name='posix')),patch.object(probe.Path,'read_text',return_value=marker):
            with patch.object(probe.subprocess,'check_output',return_value='wsl\n'),patch.object(probe.subprocess,'run',return_value=subprocess.CompletedProcess([],0)):
                with self.assertRaisesRegex(ValueError,'waf_must_be_stopped'):probe.idle_owned_wsl(identity)
            calls=[subprocess.CompletedProcess([],1),subprocess.CompletedProcess([],0,'active\n')]
            with patch.object(probe.subprocess,'check_output',side_effect=['wsl\n','container-id\n']),patch.object(probe.subprocess,'run',side_effect=calls):
                with self.assertRaisesRegex(ValueError,'containers_must_be_stopped'):probe.idle_owned_wsl(identity)
            with self.assertRaisesRegex(ValueError,'ownership_mismatch'):probe.idle_owned_wsl('b'*32)

    def test_stopped_owned_linux_lab_preconditions_are_read_only(self):
        identity='a'*32;marker=json.dumps(dict(lab_id=identity,scope='owned-jiro-m4-lab'))
        calls=[subprocess.CompletedProcess([],1),subprocess.CompletedProcess([],3,'inactive\n'),subprocess.CompletedProcess([],3,'inactive\n')]
        with patch.object(probe,'os',SimpleNamespace(name='posix')),patch.object(probe.Path,'read_text',return_value=marker),patch.object(probe.subprocess,'check_output',return_value='wsl\n'),patch.object(probe.subprocess,'run',side_effect=calls) as command:
            result=probe.idle_owned_wsl(identity)
        self.assertTrue(result['waf_stopped']);self.assertEqual(result['running_containers'],0)
        self.assertFalse(any('stop' in part for call in command.call_args_list for part in call.args[0]))


    def test_artifact_pressure_is_bounded_and_refuses_existing_files(self):
        spec=importlib.util.spec_from_file_location('pressure_driver',Path(__file__).with_name('diagnose-owned-storage.py'))
        driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)
        class StopAfterOne:
            def is_set(self):return False
            def wait(self,seconds):return True
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'pressure.json';samples=[]
            driver.artifact_pressure(path,StopAfterOne(),samples)
            self.assertEqual(len(samples),1);self.assertEqual(samples[0]['bytes'],path.stat().st_size)
            original=path.read_bytes();errors=[]
            driver.artifact_pressure(path,StopAfterOne(),errors)
            self.assertEqual(errors,[dict(error_type='FileExistsError')]);self.assertEqual(path.read_bytes(),original)

    def test_registered_distribution_must_use_the_owned_storage_directory(self):
        spec=importlib.util.spec_from_file_location('storage_driver',Path(__file__).with_name('diagnose-owned-storage.py'))
        driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)
        records=[]
        class Key:
            def __init__(self,row=None):self.row=row
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def Close(self):pass
        root_key=Key()
        fake=SimpleNamespace(HKEY_CURRENT_USER='current-user',
            OpenKey=lambda parent,name:root_key if parent=='current-user' else Key(records[int(name)]),
            QueryInfoKey=lambda key:(len(records),0,0),EnumKey=lambda key,index:str(index),
            QueryValueEx=lambda key,name:(key.row[name],1))
        with tempfile.TemporaryDirectory() as directory:
            manifest=Path(directory)/'fixture.private.json';expected=str(manifest.parent/'distribution')
            config=dict(distribution='Jiro-M4-20261108')
            with patch.dict(sys.modules,{'winreg':fake}):
                for base in [expected,chr(92)*2+'?'+chr(92)+expected]:
                    records[:]=[dict(DistributionName=config['distribution'],BasePath=base)]
                    driver.registered_owned_distribution(config,manifest)
                records[:]=[dict(DistributionName=config['distribution'],BasePath=str(manifest.parent/'unowned'))]
                with self.assertRaisesRegex(ValueError,'outside_owned_fixture'):driver.registered_owned_distribution(config,manifest)
                records[:]=[]
                with self.assertRaisesRegex(ValueError,'registration_missing'):driver.registered_owned_distribution(config,manifest)
                records[:]=[dict(DistributionName=config['distribution'],BasePath=expected)]*2
                with self.assertRaisesRegex(ValueError,'registration_missing'):driver.registered_owned_distribution(config,manifest)


if __name__=='__main__':unittest.main()
