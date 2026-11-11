"""Real-time independent watchdog supervision inside the owned fault fixture."""
from contextlib import closing
import json
import os
from pathlib import Path
import pwd
import socket
import sqlite3
import time

import pilot
import pilot_supervisor
from m4_alert_drill_guest import command, save


def qualify(root, scripts, fixture, units):
    import m2_guest as helper
    directory = root / 'supervision'
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    tag = root.name.rsplit('-', 1)[1]
    user = 'owaf-supervisor-' + tag
    command(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', user])
    identity = pwd.getpwnam(user)
    state = directory / 'state'
    state.mkdir(mode=0o700)
    os.chown(state, identity.pw_uid, identity.pw_gid)
    receiver = directory / 'receiver'
    receiver.mkdir(mode=0o700)
    waf = pwd.getpwnam('openwaf')
    os.chown(receiver, waf.pw_uid, waf.pw_gid)
    import secrets
    credential = secrets.token_hex(32)
    for path, value, owner in [(receiver/'token', credential, waf), (receiver/'mode', 'normal', waf),
                                (directory/'token', credential, identity)]:
        path.write_text(value)
        path.chmod(0o600)
        os.chown(path, owner.pw_uid, owner.pw_gid)
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
    target_config = json.loads((root/'probes/alerts.json').read_text())
    config = dict(schema=1, deployment='supervisor-'+tag, watchdog_database=str(root/'alerts/outbox.db'),
        watchdog_config_sha256=pilot.digest(target_config), webhook_url=f'http://127.0.0.1:{port}/alerts',
        webhook_token_file=str(directory/'token'))
    save(directory/'config.json', config)
    os.chown(directory/'config.json', identity.pw_uid, identity.pw_gid)
    command(['apt-get', 'install', '-y', '--no-install-recommends', 'acl'])
    command(['setfacl', '-m', 'u:'+user+':rx', root/'alerts'])
    command(['setfacl', '-m', 'u:'+user+':r', root/'alerts/outbox.db'])
    command(['runuser', '-u', user, '--', 'test', '-r', root/'alerts/outbox.db'])
    assert command(['runuser', '-u', user, '--', 'test', '-w', root/'alerts/outbox.db'], check=False).returncode != 0
    assert command(['runuser', '-u', user, '--', 'test', '-r', root/'probes/webhook-token'], check=False).returncode != 0
    name = 'owaf-supervisor-'+tag+'.service'
    timer = name.replace('.service', '.timer')
    receiver_name = 'owaf-supervisor-receiver-'+tag+'.service'
    text = (scripts/'openwaf-pilot-supervisor.service').read_text()
    text = text.replace('User=openwaf-supervisor', 'User='+user).replace('Group=openwaf-supervisor', 'Group='+user)
    text = text.replace('/opt/openwaf-pilot', str(scripts)).replace('/etc/openwaf-pilot/supervisor.json', str(directory/'config.json'))
    text = text.replace('/var/lib/openwaf-pilot-supervisor', str(state)).replace('/var/lib/openwaf-pilot-alerts', str(root/'alerts'))
    text = text.replace('[Service]', 'StartLimitIntervalSec=0\n\n[Service]')
    Path('/etc/systemd/system', name).write_text(text)
    text = (scripts/'openwaf-pilot-supervisor.timer').read_text().replace('Unit=openwaf-pilot-supervisor.service', 'Unit='+name)
    Path('/etc/systemd/system', timer).write_text(text)
    Path('/etc/systemd/system', receiver_name).write_text(
        f'[Service]\nUser=openwaf\nGroup=openwaf\nExecStart=/usr/bin/python3 {scripts}/m4_alert_receiver.py {receiver} {port}\n'
        f'ProtectSystem=strict\nReadWritePaths={receiver}\nNoNewPrivileges=yes\n')
    command(['systemctl', 'daemon-reload'])
    command(['systemctl', 'start', receiver_name])
    primary_timer = units['pilot-alerts'].replace('.service', '.timer')
    sampler_timer = units['pilot'].replace('.service', '.timer')
    report = dict(passed=False, separate_identity=True, read_only_target=True, primary_secret_denied=True,
                  independent_receiver=True, real_operator_delivery_qualified=False, cases=[])

    def rows():
        path = state/'outbox.db'
        if not path.exists():
            return []
        with closing(sqlite3.connect(path)) as db:
            return [(json.loads(payload), acked) for payload, acked in db.execute('SELECT payload,acked FROM outbox ORDER BY seq')]

    def await_event(event, reason, after):
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            for payload, acked in rows():
                if payload['event'] == event and payload['reason'] == reason and payload['observed_at'] >= after and acked == 1:
                    report['cases'].append(payload)
                    save(directory/'report.json', report)
                    return payload
            time.sleep(1)
        raise RuntimeError('supervisor transition deadline exceeded: '+reason)

    try:
        command(['systemctl', 'start', units['pilot']])
        command(['systemctl', 'start', units['pilot-alerts']])
        command(['systemctl', 'start', name])
        command(['systemctl', 'start', sampler_timer, primary_timer, timer])
        command(['systemctl', 'stop', primary_timer, units['pilot-alerts']])
        with closing(sqlite3.connect(root/'alerts/outbox.db')) as db:
            last_poll = db.execute('SELECT last_poll FROM meta').fetchone()[0]
        missing = await_event('firing', 'watchdog_missing', last_poll)
        assert missing['observed_at'] - last_poll > pilot_supervisor.MAX_GAP
        report['missing_elapsed_seconds'] = missing['observed_at'] - last_poll
        command(['systemctl', 'start', units['pilot-alerts']])
        command(['systemctl', 'start', primary_timer])
        await_event('resolved', 'watchdog_missing', missing['observed_at'])
        # The primary destination commits but returns the wrong event ID. The
        # supervisor uses a different receiver and credential throughout.
        (root/'alert-receiver/mode').write_text('wrong-ack')
        command(['systemctl', 'kill', '--signal=SIGSTOP', fixture['backend_unit']])
        command(['systemctl', 'start', units['pilot']], check=False)
        command(['systemctl', 'start', units['pilot-alerts']], check=False)
        began = time.time()
        stalled = await_event('firing', 'watchdog_delivery_stalled', began)
        with closing(sqlite3.connect(state/'outbox.db')) as db:
            pending_since = db.execute('SELECT since FROM watchdog_progress').fetchone()[0]
        assert stalled['observed_at'] - pending_since > pilot_supervisor.MAX_GAP
        report['delivery_stalled_seconds'] = stalled['observed_at'] - pending_since
        (root/'alert-receiver/mode').write_text('normal')
        command(['systemctl', 'kill', '--signal=SIGCONT', fixture['backend_unit']])
        deadline = time.monotonic() + 90
        while command(['systemctl', 'start', units['pilot']], check=False).returncode != 0:
            if time.monotonic() >= deadline:
                raise RuntimeError('real canary did not recover after backend resume')
            time.sleep(1)
        command(['systemctl', 'start', units['pilot-alerts']])
        await_event('resolved', 'watchdog_delivery_stalled', stalled['observed_at'])
        command(['setfacl', '-x', 'u:'+user, root/'alerts/outbox.db'])
        began = time.time()
        command(['systemctl', 'start', name], check=False)
        unavailable = await_event('firing', 'watchdog_state_unavailable', began)
        command(['setfacl', '-m', 'u:'+user+':r', root/'alerts/outbox.db'])
        command(['systemctl', 'start', name])
        await_event('resolved', 'watchdog_state_unavailable', unavailable['observed_at'])
        with closing(sqlite3.connect(state/'outbox.db')) as db:
            assert db.execute('SELECT count(*) FROM outbox WHERE acked=0').fetchone()[0] == 0
        assert helper.api(fixture, 'health')['healthy']
        report['passed'] = True
    finally:
        command(['systemctl', 'stop', timer, name, receiver_name, primary_timer, sampler_timer], check=False)
        (root/'alert-receiver/mode').write_text('normal')
        command(['systemctl', 'kill', '--signal=SIGCONT', fixture['backend_unit']], check=False)
        command(['setfacl', '-m', 'u:'+user+':r', root/'alerts/outbox.db'], check=False)
        save(directory/'report.json', report)
    return report
