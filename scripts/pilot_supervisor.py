"""Independently supervise the pilot alert watchdog using a separate durable outbox."""
import argparse
from contextlib import closing
import json
import math
from pathlib import Path
import re
import sqlite3
import sys
import time

import pilot
import pilot_alerts


MAX_GAP = 180


def load(path):
    config = json.loads(path.read_text())
    expected = {'schema', 'deployment', 'watchdog_database', 'watchdog_config_sha256',
                'webhook_url', 'webhook_token_file'}
    if set(config) != expected or config['schema'] != 1:
        raise ValueError('invalid supervisor configuration')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', config['deployment']):
        raise ValueError('invalid deployment identifier')
    if not re.fullmatch(r'[a-f0-9]{64}', config['watchdog_config_sha256']):
        raise ValueError('invalid watchdog configuration identity')
    for name in ['watchdog_database', 'webhook_token_file']:
        if not Path(config[name]).is_absolute():
            raise ValueError('absolute paths required')
    pilot.url(config['webhook_url'])
    return config


def observe(db, config, cursor, now):
    try:
        path = Path(config['watchdog_database'])
        if path.stat().st_size > 32 << 20:
            raise ValueError('oversized watchdog database')
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=2)) as source:
            metadata = source.execute('SELECT config,last_poll FROM meta LIMIT 2').fetchall()
            pending = source.execute('SELECT id FROM outbox WHERE acked=0 ORDER BY seq LIMIT 1025').fetchall()
        # The primary can commit while this process waits for SQLite locks.
        # Validate its timestamp against the completed read, not an earlier tick.
        now = max(now, time.time())
        if len(metadata) != 1 or len(pending) > 1024:
            raise ValueError('invalid watchdog state')
        identity, last_poll = metadata[0]
        if identity != config['watchdog_config_sha256']:
            raise ValueError('watchdog configuration mismatch')
        if not isinstance(last_poll, (int, float)) or not math.isfinite(last_poll) or not 0 <= last_poll <= now:
            raise ValueError('invalid watchdog observation time')
        db.execute('CREATE TABLE IF NOT EXISTS watchdog_progress(singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT, since REAL NOT NULL)')
        previous = db.execute('SELECT identity,since FROM watchdog_progress WHERE singleton=1').fetchone()
        first = pending[0][0] if pending else None
        since = previous[1] if previous and previous[0] == first else now
        db.execute('INSERT OR REPLACE INTO watchdog_progress VALUES (1,?,?)', (first, since))
        if last_poll == 0 or now - last_poll > MAX_GAP:
            reason = 'watchdog_missing'
        elif pending and now - since > MAX_GAP:
            reason = 'watchdog_delivery_stalled'
        else:
            return now, [(now, None)]
        return now, [(now, dict(reason=reason, checks=[]))]
    except (OSError, sqlite3.Error):
        return cursor, [(now, dict(reason='watchdog_state_unavailable', checks=[]))]
    except (ValueError, TypeError):
        return cursor, [(now, dict(reason='watchdog_state_invalid', checks=[]))]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    args = parser.parse_args()
    config = load(args.config)
    if args.state.resolve() == Path(config['watchdog_database']).resolve():
        raise ValueError('supervisor requires a separate state database')
    result = pilot_alerts.run(args.state, config, observe)
    print(json.dumps(result))
    return 0 if result['healthy'] and result['pending'] == 0 else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, sqlite3.Error, KeyError, TypeError):
        print('Watchdog supervisor failed; inspect protected configuration and external supervision.', file=sys.stderr)
        sys.exit(2)
