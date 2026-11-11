"""Certificate-bound form destinations and identity-client protocol fixtures."""
import unittest
import importlib.util
import json
import sqlite3
from pathlib import Path
from pathlib import PurePosixPath

from m4_identity_client import Forms, otp, public_keys
from m4_identity_recovery_guest import relocate_collector_unit

spec = importlib.util.spec_from_file_location('deployment_evidence', Path(__file__).with_name('check-deployment-recovery-evidence.py'))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class IdentityRecoveryTests(unittest.TestCase):
    def test_checkpoint_accounts_for_pending_delivery_without_accepting_loss(self):
        sender, receiver = sqlite3.connect(':memory:'), sqlite3.connect(':memory:')
        self.addCleanup(sender.close)
        self.addCleanup(receiver.close)
        sender.executescript('CREATE TABLE events(id TEXT,data BLOB); CREATE TABLE export_outbox(id TEXT,data BLOB);')
        receiver.executescript('CREATE TABLE collected_events(id TEXT,data BLOB); CREATE TABLE collector_totals(records INTEGER,occurrences INTEGER); INSERT INTO collector_totals VALUES(1,1);')
        for name in ['delivered', 'pending']:
            raw = json.dumps(dict(id=name, occurrences=1)).encode()
            sender.execute('INSERT INTO events VALUES(?,?)', (name, raw))
            target = receiver if name == 'delivered' else sender
            table = 'collected_events' if name == 'delivered' else 'export_outbox'
            target.execute('INSERT INTO '+table+' VALUES(?,?)', (name, raw))
        self.assertEqual(evidence.reconcile_events(sender, receiver, 2, True)[1], 1)
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2)
        sender.execute('DELETE FROM export_outbox')
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2, True)
        receiver.execute("INSERT INTO collected_events SELECT 'pending', ?", (b'altered',))
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2, True)
        receiver.execute("UPDATE collected_events SET data=? WHERE id='pending'", (sender.execute("SELECT data FROM events WHERE id='pending'").fetchone()[0],))
        receiver.execute('UPDATE collector_totals SET records=2,occurrences=2')
        self.assertEqual(evidence.reconcile_events(sender, receiver, 2)[1], 0)

    def test_key_set_order_is_irrelevant_but_duplicate_identity_refused(self):
        keys = [{'kid':'first', 'n':'a'}, {'kid':'second', 'n':'b'}]
        self.assertEqual(public_keys({'keys':keys}), public_keys({'keys':list(reversed(keys))}))
        with self.assertRaises(ValueError):
            public_keys({'keys':[keys[0], keys[0]]})

    def test_collector_database_and_sandbox_move_together(self):
        root = PurePosixPath('/var/lib/owaf-m2-1234abcd')
        restored = root/'restored'
        before = f'ExecStart=collector -db={root}/collector/events.db\nReadWritePaths={root}/collector\n'
        after = relocate_collector_unit(before, root, restored)
        self.assertIn(f'-db={restored}/state/collector.db', after)
        self.assertIn(f'ReadWritePaths={restored}/state', after)
        self.assertNotIn(str(root/'collector'), after)

    def test_form_decodes_action_and_preserves_hidden_state(self):
        text = '<form method="post" action="https://idp.jiro.test/login?a=1&amp;b=2"><input name="username"><input name="session_code" value="bound"></form>'
        form = Forms(text).login('username', 'https://idp.jiro.test')
        self.assertEqual(form['action'], 'https://idp.jiro.test/login?a=1&b=2')
        self.assertEqual(form['fields']['session_code'], 'bound')

    def test_form_refuses_external_origin_and_plain_http(self):
        for url in ['https://other.test/login', 'http://idp.jiro.test/login']:
            with self.subTest(url=url), self.assertRaises(ValueError):
                Forms('<form method="post" action="'+url+'"><input name="otp"></form>').login('otp', 'https://idp.jiro.test')

    def test_ambiguous_login_forms_refused(self):
        form = '<form method="post" action="https://idp.jiro.test/login"><input name="otp"></form>'
        with self.assertRaises(ValueError):
            Forms(form + form).login('otp', 'https://idp.jiro.test')

    def test_hmac_counter_vector_and_base32_agree(self):
        self.assertEqual(otp('12345678901234567890', 1), '287082')
        self.assertEqual(otp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1, encoded=True), '287082')


if __name__ == '__main__':
    unittest.main()
