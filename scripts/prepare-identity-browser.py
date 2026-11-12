"""Prepare pinned headless Chromium only in an explicitly owned disposable VM."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import time
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vm', required=True)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--disposable-vm', action='store_true', required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    assert re.fullmatch(r'openwaf-m2-24\.04-[a-f0-9]{8}', args.vm)
    vm = repo / 'artifacts/m2-vms' / args.vm
    assert json.loads((vm / 'result.json').read_text())['vm'] == args.vm
    runtime = args.runtime.resolve(strict=True)
    facts = json.loads((runtime / 'runtime.json').read_text())
    assert re.fullmatch(r'v\d+\.\d+\.\d+', facts['node_version'])
    node = runtime / ('node-' + facts['node_version'] + '-linux-x64.tar.xz')
    bundle = runtime / 'playwright-runtime.tar'
    for path, key in [(node, 'node_archive_sha256'), (bundle, 'playwright_bundle_sha256')]:
        assert hashlib.sha256(path.read_bytes()).hexdigest() == facts[key]
    vbox = r'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
    info = subprocess.run([vbox, 'showvminfo', args.vm, '--machinereadable'], check=True, capture_output=True, text=True).stdout
    assert 'VMState="running"' in info
    port = re.search(r'Forwarding\(0\)="ssh,tcp,127\.0\.0\.1,(\d+),,22"', info)[1]
    opts = ['-i', str(vm / 'identity'), '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(vm / 'known_hosts')]
    ssh = ['ssh', *opts, '-p', port, 'qualifier@127.0.0.1']
    for _ in range(90):
        if subprocess.run([*ssh, 'true'], capture_output=True).returncode == 0:
            break
        time.sleep(2)
    else:
        raise RuntimeError('owned VM SSH startup deadline')
    remote = '/opt/jiro-identity-browser'
    guard = ('import json;from pathlib import Path;p=Path(' + repr(remote) + ');'
             'assert p.resolve()==p and not p.is_symlink();'
             'assert not p.exists() or (p.is_dir() and (p/"runtime.json").is_file() and '
             'json.loads((p/"runtime.json").read_text())==' + repr(facts) + ')')
    subprocess.run([*ssh, shlex.join(['sudo', 'python3', '-c', guard])], check=True)
    stage = '/tmp/owaf-browser-runtime-' + uuid.uuid4().hex[:8]
    subprocess.run([*ssh, 'mkdir -m 700 ' + stage + ' && sudo mkdir -p ' + remote], check=True)
    subprocess.run(['scp', *opts, '-P', port, str(node), str(bundle), str(runtime / 'runtime.json'),
                    'qualifier@127.0.0.1:' + stage + '/'], check=True, timeout=300)
    script = f'''set -eu
cd {remote}
cp {stage}/{node.name} {stage}/playwright-runtime.tar {stage}/runtime.json .
echo "{facts['node_archive_sha256']}  {node.name}" | sha256sum -c -
echo "{facts['playwright_bundle_sha256']}  playwright-runtime.tar" | sha256sum -c -
tar -xf {node.name}
tar -xf playwright-runtime.tar
export PATH={remote}/node-{facts['node_version']}-linux-x64/bin:$PATH
export PLAYWRIGHT_BROWSERS_PATH={remote}/browsers
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends libnss3-tools libatomic1
node node_modules/playwright/cli.js install --with-deps --only-shell chromium
chown -R root:root {remote}
chmod -R a+rX {remote}
node -e "console.log(require('playwright/package.json').version)"
rm -- {stage}/{node.name} {stage}/playwright-runtime.tar {stage}/runtime.json
rmdir {stage}
'''
    subprocess.run([*ssh, shlex.join(['sudo', 'bash', '-c', script])], check=True, timeout=1200)
    print('Owned VM browser runtime prepared', flush=True)


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('preparation requires assertions')
    main()
