"""Telegram transport validation and outbox retry tests with synthetic credentials."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import urllib.error

import pilot
import pilot_alerts as alerts
import pilot_supervisor as supervisor


class TelegramTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.token = self.root / 'bot-token'
        self.token.write_text('123456:' + 'synthetic_test_' * 3)
        self.token.chmod(0o600)
        self.config = dict(schema=1, deployment='telegram-test',
            pilot_manifest=str(self.root / 'manifest.json'), pilot_database=str(self.root / 'evidence.db'),
            telegram=dict(bot_token_file=str(self.token), chat_id='123456789'))
        self.event = dict(schema=1, event_id='test_event', deployment='telegram-test', event='firing',
            reason='sample_failed', checks=['gateway_health'], observed_at=time.time())
        self.ack = dict(ok=True, result=dict(message_id=7, chat=dict(id=123456789)))

    def tearDown(self):
        self.temporary.cleanup()

    def send(self, payload, ack=None, error=None):
        response = Mock()
        response.status = 200
        response.read.return_value = json.dumps(self.ack if ack is None else ack).encode()
        opener = Mock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        if error is not None:
            opener.open.side_effect = error
        sender = Mock()
        with patch('pilot_alerts.urllib.request.build_opener', return_value=opener):
            alerts.post_worker(self.config, payload, sender)
        sender.close.assert_called_once()
        return sender.send.call_args.args[0], opener

    def test_primary_and_supervisor_load_telegram_destination(self):
        path = self.root / 'config.json'
        path.write_text(json.dumps(self.config))
        self.assertEqual(alerts.load(path), self.config)
        config = dict(schema=1, deployment='independent', watchdog_database=str(self.root / 'alerts.db'),
            watchdog_config_sha256=pilot.digest(self.config), telegram=self.config['telegram'])
        path.write_text(json.dumps(config))
        self.assertEqual(supervisor.load(path), config)

    def test_mixed_destinations_and_invalid_chat_ids_reject(self):
        path = self.root / 'config.json'
        for chat in [True, 0, '', 'https://example.invalid', 'user_name', None]:
            path.write_text(json.dumps(dict(self.config, telegram=dict(self.config['telegram'], chat_id=chat))))
            with self.subTest(chat=chat), self.assertRaises(ValueError):
                alerts.load(path)
        path.write_text(json.dumps(dict(self.config, webhook_url='http://localhost:1', webhook_token_file=str(self.token))))
        with self.assertRaises(ValueError):
            alerts.load(path)

    def test_message_contains_fixed_alert_fields_and_stable_identity(self):
        text = alerts.telegram_message(json.dumps(self.event))
        self.assertIn('Jiro pilot alert FIRING', text)
        self.assertIn('Event test_event', text)
        self.assertIn('gateway_health', text)
        self.assertNotIn(self.token.read_text(), text)
        with self.assertRaises(ValueError):
            alerts.telegram_message(json.dumps(dict(self.event, raw_request='private payload')))

    def test_expected_chat_and_message_acknowledgement_required(self):
        accepted, opener = self.send(json.dumps(self.event))
        self.assertTrue(accepted)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.host, 'api.telegram.org')
        self.assertTrue(request.full_url.endswith('/sendMessage'))
        body = json.loads(request.data)
        self.assertEqual(body['chat_id'], '123456789')
        self.assertEqual(body['link_preview_options'], dict(is_disabled=True))
        self.assertNotIn('parse_mode', body)
        self.assertIsNone(request.get_header('Authorization'))
        for ack in [dict(ok=False), dict(ok=True),
                    dict(ok=True, result=dict(message_id=7, chat=dict(id=987))),
                    dict(ok=True, result=dict(message_id=True, chat=dict(id=123456789)))]:
            with self.subTest(ack=ack):
                self.assertFalse(self.send(json.dumps(self.event), ack=ack)[0])

    def test_rate_limits_and_network_failures_preserve_failure_result(self):
        for error in [TimeoutError(), urllib.error.HTTPError('https://api.telegram.org', 429, 'rate limited', {}, None)]:
            with self.subTest(error=type(error).__name__):
                self.assertFalse(self.send(json.dumps(self.event), error=error)[0])

    def test_token_path_and_message_injection_reject(self):
        self.token.write_text('invalid/credential')
        accepted, opener = self.send(json.dumps(self.event))
        self.assertFalse(accepted)
        opener.open.assert_not_called()
        with self.assertRaises(ValueError):
            alerts.telegram_message(json.dumps(dict(self.event, reason='https://secret.invalid')))

    def test_unacknowledged_delivery_retries_the_same_outbox_identity(self):
        state = self.root / 'alerts.db'
        def observed(db, config, cursor, now):
            return now, [(now, dict(reason='sample_failed', checks=['gateway_health']))]
        sent = []
        def delivery(config, payload):
            sent.append(json.loads(payload)['event_id'])
            return len(sent) > 1
        with patch('pilot_alerts.deliver_one', side_effect=delivery):
            self.assertEqual(alerts.run(state, self.config, observed)['pending'], 1)
            self.assertEqual(alerts.run(state, self.config, observed)['pending'], 0)
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0], sent[1])
        with closing(sqlite3.connect(state)) as db:
            self.assertEqual(db.execute('SELECT count(*),sum(acked) FROM outbox').fetchone(), (1, 1))


if __name__ == '__main__':
    unittest.main()
