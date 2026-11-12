"""Run browser recovery with per-run NSS trust, private homes and stdin-only secrets."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile


def browser_executable(runtime):
    metadata = json.loads((runtime / 'node_modules/playwright-core/browsers.json').read_text())
    shells = [value for value in metadata['browsers'] if value['name'] == 'chromium-headless-shell']
    assert len(shells) == 1 and re.fullmatch(r'[0-9]+', shells[0]['revision'])
    path = runtime / 'browsers' / ('chromium_headless_shell-' + shells[0]['revision']) / 'chrome-headless-shell-linux64/chrome-headless-shell'
    assert path.is_file() and path.resolve().is_relative_to((runtime / 'browsers').resolve())
    return path


def exercise(root, sources, phase, payload):
    import pwd
    runtime = Path('/opt/jiro-identity-browser')
    facts = json.loads((runtime / 'runtime.json').read_text())
    assert facts == json.loads((sources / 'browser-runtime.json').read_text())
    executable = browser_executable(runtime)
    node = runtime / ('node-' + facts['node_version'] + '-linux-x64/bin/node')
    identity = pwd.getpwnam('qualifier')
    homes = []
    try:
        for _ in range(2):
            home = Path(tempfile.mkdtemp(prefix='owaf-browser-', dir='/tmp'))
            homes.append(home)
            os.chown(home, identity.pw_uid, identity.pw_gid)
        home, untrusted = homes
        source = sources / 'identity-recovery.cjs'
        script = home / source.name
        shutil.copyfile(source, script)
        script.chmod(0o644)
        trust = home / 'root.pem'
        shutil.copyfile(root / 'trust/root.pem', trust)
        trust.chmod(0o644)
        database = home / '.local/share/pki/nssdb'
        database.mkdir(parents=True)
        for directory in [home / '.local', home / '.local/share', home / '.local/share/pki', database]:
            os.chown(directory, identity.pw_uid, identity.pw_gid)
        def run(arguments):
            subprocess.run(['runuser', '-u', 'qualifier', '--', *map(str, arguments)],
                check=True, capture_output=True, timeout=30)
        run(['certutil', '-d', 'sql:' + str(database), '-N', '--empty-password'])
        run(['certutil', '-d', 'sql:' + str(database), '-A', '-t', 'C,,', '-n', 'Jiro owned reference root', '-i', trust])
        arguments = ['runuser', '-u', 'qualifier', '--', 'env', 'HOME=' + str(home),
            'NODE_PATH=' + str(runtime / 'node_modules'), 'PLAYWRIGHT_BROWSERS_PATH=' + str(runtime / 'browsers'),
            str(node), str(script)]
        with (root / ('browser-' + phase + '.stderr.private.log')).open('w') as errors:
            result = subprocess.run(arguments, input=json.dumps(dict(payload, phase=phase, untrusted_home=str(untrusted), browser_executable=str(executable))),
                text=True, stdout=subprocess.PIPE, stderr=errors, timeout=300)
        if result.returncode:
            raise RuntimeError('browser phase failed: ' + phase + '; protected diagnostics retained')
        report = json.loads(result.stdout)
        assert report['passed'] and report['phase'] == phase and not report['ignore_https_errors']
        from m4_business_recovery_guest import digest
        report.update(ca_sha256=digest(trust), runner_sha256=digest(source), runtime=facts,
                      private_homes_removed=True, browser_user='qualifier')
        (root / ('browser-' + phase + '.json')).write_text(json.dumps(report, indent=2) + '\n')
        return report
    finally:
        # Each path is created by mkdtemp here; no user-supplied deletion target.
        for home in homes:
            assert home.parent == Path('/tmp') and home.name.startswith('owaf-browser-')
            shutil.rmtree(home)
