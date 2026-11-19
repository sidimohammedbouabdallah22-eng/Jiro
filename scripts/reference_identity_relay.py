"""Refresh the owned reference identity relay from its active Docker endpoint."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile


def identity_address(container, network, owner):
    if (container['Config'].get('Labels') or {}).get('jiro.identity') != owner:
        raise ValueError('Identity container ownership mismatch')
    if container['State']['Running'] is not True:
        raise ValueError('Identity container is stopped')
    networks = container['NetworkSettings']['Networks']
    if set(networks) != {network}:
        raise ValueError('Identity container network mismatch')
    address = ipaddress.IPv4Address(networks[network]['IPAddress'])
    if (not address.is_private or address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_reserved or address.is_multicast):
        raise ValueError('Identity relay requires a private container address')
    return str(address)


def refresh_unit(path, address):
    address = str(ipaddress.IPv4Address(address))
    lines = path.read_text().splitlines()
    commands = [index for index, line in enumerate(lines) if line.startswith('ExecStart=')]
    if len(commands) != 1:
        raise ValueError('Expected one reference relay command')
    index = commands[0]
    command = lines[index]
    if not command.startswith('ExecStart=/usr/bin/socat TCP-LISTEN:32821,bind=127.0.0.1,') or not command.endswith(':8443'):
        raise ValueError('Unexpected reference relay command')
    prefix, separator, previous = command.rpartition(' TCP:')
    if not separator:
        raise ValueError('Missing reference relay destination')
    ipaddress.IPv4Address(previous.removesuffix(':8443'))
    lines[index] = prefix+' TCP:'+address+':8443'
    mode = path.stat().st_mode & 0o777
    descriptor, name = tempfile.mkstemp(prefix=path.name+'.', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, 'w', encoding='ascii') as output:
            output.write('\n'.join(lines)+'\n')
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def prepare(active_path, unit_path, owner):
    active = json.loads(active_path.read_text())
    containers = active['identity_containers']
    for name in [containers['db'], containers['idp']]:
        raw = subprocess.check_output(['docker', 'inspect', name], timeout=30)
        row = json.loads(raw)[0]
        if (row['Config'].get('Labels') or {}).get('jiro.identity') != owner:
            raise ValueError('Identity container ownership mismatch')
        if set(row['NetworkSettings']['Networks']) != {active['identity_network']}:
            raise ValueError('Identity container network mismatch')
    subprocess.run(['docker', 'start', containers['db'], containers['idp']],
                   check=True, capture_output=True, timeout=60)
    raw = subprocess.check_output(['docker', 'inspect', containers['idp']], timeout=30)
    container = json.loads(raw)[0]
    address = identity_address(container, active['identity_network'], owner)
    refresh_unit(unit_path, address)
    subprocess.run(['systemctl', 'daemon-reload'], check=True, capture_output=True, timeout=60)
    return address


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--active', type=Path, required=True)
    parser.add_argument('--unit-file', type=Path, required=True)
    parser.add_argument('--owner', required=True)
    args = parser.parse_args()
    prepare(args.active, args.unit_file, args.owner)
