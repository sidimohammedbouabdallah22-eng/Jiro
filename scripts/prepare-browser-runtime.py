"""Build verified Linux Node/Playwright inputs for the owned identity browser lab."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import urllib.request


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            value.update(block)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--node-version', default='v26.8.2')
    args = parser.parse_args()
    if not re.fullmatch(r'v\d+\.\d+\.\d+', args.node_version):
        raise ValueError('expected a pinned Node release version')
    repo = Path(__file__).resolve().parents[1]
    modules = repo / 'tools/ui-check/node_modules'
    for name in ['playwright', 'playwright-core']:
        if json.loads((modules / name / 'package.json').read_text())['version'] != '1.64.1':
            raise ValueError('run npm ci in tools/ui-check for the pinned qualification dependencies')
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    name = 'node-' + args.node_version + '-linux-x64.tar.xz'
    base = 'https://nodejs.org/dist/' + args.node_version + '/'
    sums = urllib.request.urlopen(base + 'SHASUMS256.txt', timeout=30).read(1 << 20)
    (out / 'SHASUMS256.txt').write_bytes(sums)
    matches = [line.split()[0] for line in sums.decode().splitlines() if line.split()[-1] == name]
    if len(matches) != 1 or not re.fullmatch(r'[a-f0-9]{64}', matches[0]):
        raise ValueError('official checksum entry missing or ambiguous')
    archive = out / name
    if not archive.exists():
        urllib.request.urlretrieve(base + name, archive)
    if digest(archive) != matches[0]:
        raise ValueError('Linux Node archive checksum mismatch')
    bundle = out / 'playwright-runtime.tar'
    def include(member):
        if '__pycache__' in member.name:
            return None
        if not (member.isfile() or member.isdir()):
            raise ValueError('unexpected linked or special package member')
        return member
    with tarfile.open(bundle, 'w') as tar:
        for package in ['playwright', 'playwright-core']:
            tar.add(modules / package, arcname='node_modules/' + package, filter=include)
    result = dict(node_version=args.node_version, node_archive_sha256=matches[0],
                  playwright='1.64.1', playwright_bundle_sha256=digest(bundle))
    (out / 'runtime.json').write_text(json.dumps(result, indent=2) + '\n')
    print(out / 'runtime.json')


if __name__ == '__main__':
    main()
