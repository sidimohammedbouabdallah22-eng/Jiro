"""Package the exact Linux amd64 Compose image binaries for the owned host lab."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile


def checked_blob(archive, descriptor):
    algorithm, digest = descriptor['digest'].split(':', 1)
    assert algorithm == 'sha256' and len(digest) == 64
    data = archive.extractfile('blobs/sha256/' + digest).read()
    assert len(data) == descriptor['size'] and sha256(data).hexdigest() == digest
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    release, output = args.release, args.output
    release_sha = sha256(release.read_bytes()).hexdigest()
    assert release_sha == Path(str(release) + '.sha256').read_text().split()[0]
    with tarfile.open(release) as bundle:
        image_member, = [member for member in bundle
                         if member.name.endswith('/jiro-image.tar.gz')]
        assert image_member.isfile() and image_member.size <= 256 << 20
        image_data = bundle.extractfile(image_member).read()

    names = {'usr/local/bin/waf-server', 'usr/local/bin/event-collector'}
    binaries = {}
    with tarfile.open(fileobj=io.BytesIO(image_data)) as image:
        subject, = json.load(image.extractfile('index.json'))['manifests']
        index = json.loads(checked_blob(image, subject))
        platform, = [item for item in index['manifests']
                     if item.get('platform') == {'os': 'linux', 'architecture': 'amd64'}]
        manifest = json.loads(checked_blob(image, platform))
        for layer in manifest['layers']:
            with tarfile.open(fileobj=io.BytesIO(checked_blob(image, layer))) as contents:
                for entry in contents:
                    path = entry.name.removeprefix('./')
                    assert not path.startswith('usr/local/bin/.wh.'), 'unsupported executable layer whiteout'
                    if path in names:
                        assert entry.isfile() and entry.size <= 128 << 20
                        binaries[path.rsplit('/', 1)[-1]] = contents.extractfile(entry).read()
    assert len(binaries) == len(names)

    output.mkdir(parents=True, exist_ok=True)
    transport = output / 'preview-test-binaries.tar.gz'
    with tarfile.open(transport, 'x:gz') as destination:
        for name, data in sorted(binaries.items()):
            entry = tarfile.TarInfo('usr/lib/openwaf/' + name)
            entry.mode = 0o755
            entry.size = len(data)
            destination.addfile(entry, io.BytesIO(data))
    transport_sha = sha256(transport.read_bytes()).hexdigest()
    Path(str(transport) + '.sha256').write_text(f'{transport_sha}  {transport.name}\n')
    proof = dict(release_sha256=release_sha, image_id=subject['digest'],
                 platform_manifest=platform['digest'], transport_sha256=transport_sha,
                 binaries={name: sha256(data).hexdigest() for name, data in binaries.items()})
    (output / 'binary-source.json').write_text(json.dumps(proof, indent=2) + '\n')
    print(transport.resolve())


if __name__ == '__main__':
    main()
