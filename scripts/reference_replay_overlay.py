"""Validate the narrow live authorization overlay for the owned reference replay.

This is not a coordinated recovery backup. Security SQLite stores deliberately
remain at the verified cold baseline; live exclusive stores must not be copied.
No extraction or SQL execution occurs in this module.
"""
import hashlib
import json
import math
from pathlib import Path
import re
import tarfile


FILES = frozenset(
    ['state/policy.json', 'state/policy.json.accounts.json',
     'state/policy.json.audit.jsonl'] +
    ['assets/' + name for name in (
        'admin-token', 'event-token', 'admin.pem', 'admin.key', 'root.pem',
        'proxy.pem', 'proxy.key', 'authentication.json',
        'administrator-factor.private.json', 'identity-fixture.private.json',
        'client-secret', 'provider.env', 'provider.pem', 'provider.key')] +
    ['profile/reference-manifest.json'] +
    ['databases/' + app + '.sql' for app in ('dolibarr', 'prestashop', 'identity')])
MAX_BYTES = 128 << 20
HOSTS = frozenset(('console.jiro.test', 'idp.jiro.test', 'erp.joint.test', 'shop.joint.test'))


def loopback_hosts(text):
    """Refresh only replay names after WSL regenerates hosts at startup.

    Callers must first verify ownership of the isolated distro. Conflicting
    mappings are rejected rather than silently redirecting another endpoint.
    """
    present = set()
    for line in text.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) < 2:
            continue
        names = HOSTS.intersection(name.lower() for name in fields[1:])
        if names and fields[0] != '127.0.0.1':
            raise ValueError('Replay origin has a conflicting address')
        present.update(names)
    missing = HOSTS - present
    if not missing:
        return text
    return text + ('' if not text or text.endswith('\n') else '\n') + '127.0.0.1 ' + ' '.join(sorted(missing)) + '\n'


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate overlay JSON key')
        result[key] = value
    return result


def load_overlay(path):
    """Return verified metadata and bounded bytes without exposing secret values."""
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError('Unsafe or oversized replay overlay')
    members, total = {}, 0
    with tarfile.open(path, 'r|*') as archive:
        for item in archive:
            if (not item.isfile() or item.name not in FILES | {'manifest.json'}
                    or item.name in members or item.size < 0):
                raise ValueError('Unexpected or duplicate overlay member')
            total += item.size
            if total > MAX_BYTES or (item.name == 'manifest.json' and item.size > 65536):
                raise ValueError('Expanded overlay exceeds budget')
            payload = archive.extractfile(item).read(item.size + 1)
            if len(payload) != item.size:
                raise ValueError('Truncated overlay member')
            members[item.name] = payload
    if set(members) != FILES | {'manifest.json'}:
        raise ValueError('Incomplete replay overlay')
    manifest = json.loads(members.pop('manifest.json'), object_pairs_hook=unique_object)
    if (not isinstance(manifest, dict)
            or type(manifest.get('schema')) is not int or manifest['schema'] != 1
            or manifest.get('scope') != 'live-authorization-overlay-with-baseline-security-stores'
            or manifest.get('source_services_stopped') is not False
            or manifest.get('human_factor_secret_not_exercised') is not True
            or not isinstance(manifest.get('files'), dict)
            or set(manifest['files']) != FILES):
        raise ValueError('Incorrect replay-overlay scope')
    start, end = manifest.get('started_at'), manifest.get('completed_at')
    if (type(start) not in (int, float) or type(end) not in (int, float)
            or not math.isfinite(start) or not math.isfinite(end)
            or not 0 < start <= end <= start + 180):
        raise ValueError('Invalid capture interval')
    for name, payload in members.items():
        expected = manifest['files'][name]
        if (not isinstance(expected, dict) or set(expected) != {'bytes', 'sha256'}
                or type(expected['bytes']) is not int
                or expected['bytes'] != len(payload)
                or not isinstance(expected['sha256'], str)
                or re.fullmatch('[a-f0-9]{64}', expected['sha256']) is None
                or hashlib.sha256(payload).hexdigest() != expected['sha256']):
            raise ValueError('Overlay content does not match capture manifest')
    if (hashlib.sha256(members['state/policy.json.accounts.json']).hexdigest()
            != manifest.get('source_accounts_sha256')):
        raise ValueError('Current authorization state is not bound to capture')
    return manifest, members
