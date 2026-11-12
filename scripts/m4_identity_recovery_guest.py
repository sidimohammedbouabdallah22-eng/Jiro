"""Named private-CA TLS and real Keycloak recovery in an owned Linux VM."""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid

import m4_business_recovery_guest as recovery
from deployment_host import snapshot as host_snapshot
from m4_identity_client import Client, otp, public_keys


def save(path, value):
    recovery.save(path, value)


def command(args, timeout=600):
    return recovery.run(args, timeout=timeout).stdout


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def certificate(root):
    authority = root/'authority'
    authority.mkdir(mode=0o700)
    command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '730',
        '-subj', '/CN=Jiro lab root', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:1',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', authority/'root.key', '-out', authority/'root.pem'])
    command(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Jiro lab issuer',
        '-keyout', authority/'issuer.key', '-out', authority/'issuer.csr'])
    (authority/'issuer.ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n')
    command(['openssl', 'x509', '-req', '-in', authority/'issuer.csr', '-CA', authority/'root.pem',
        '-CAkey', authority/'root.key', '-CAcreateserial', '-days', '365', '-extfile', authority/'issuer.ext', '-out', authority/'issuer.pem'])
    command(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=console.jiro.test',
        '-keyout', authority/'leaf.key', '-out', authority/'leaf.csr'])
    (authority/'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:console.jiro.test,DNS:idp.jiro.test,DNS:application.test,DNS:portal.test\n')
    for name, days in [('initial', '90'), ('renewed', '100'), ('expiring', '7'), ('expired', '0')]:
        command(['openssl', 'x509', '-req', '-in', authority/'leaf.csr', '-CA', authority/'issuer.pem',
            '-CAkey', authority/'issuer.key', '-CAcreateserial', '-days', days,
            '-extfile', authority/'leaf.ext', '-out', authority/(name+'.pem')])
    trust = root/'trust'
    trust.mkdir(mode=0o755)
    trust.chmod(0o755)
    shutil.copyfile(authority/'root.pem', trust/'root.pem')
    (trust/'root.pem').chmod(0o644)
    return authority


def leaf(root, authority, name, target='tls'):
    import pwd
    identity = pwd.getpwnam('openwaf')
    path = root/target/'cert.next.pem'
    path.write_bytes((authority/(name+'.pem')).read_bytes()+(authority/'issuer.pem').read_bytes())
    os.chown(path, 0, identity.pw_gid)
    path.chmod(0o640)
    path.replace(root/target/'cert.pem')


def relocate_collector_unit(text, root, restored):
    text = text.replace(str(root/'collector/events.db'), str(restored/'state/collector.db'))
    return text.replace(str(root/'collector'), str(restored/'state'))


def main():
    import pwd
    import m2_guest as helper
    if not __debug__:
        raise RuntimeError('qualification requires assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['root', 'sources', 'package']:
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--package-sha256', required=True)
    parser.add_argument('--server-sha256', required=True)
    parser.add_argument('--browser', action='store_true')
    args = parser.parse_args()
    root, scripts = args.root, args.sources
    assert os.geteuid() == 0 and re.fullmatch(r'/var/lib/owaf-m2-[a-f0-9]{8}', str(root))
    assert command(['systemd-detect-virt', '--vm']).strip() == 'oracle'
    assert recovery.digest(args.package) == args.package_sha256
    try:
        helper.setup(root, args.package, args.package)
    except Exception as error:
        output = getattr(error, 'output', b'')
        print(output.decode(errors='replace')[-32768:] if isinstance(output, bytes) else str(output)[-32768:], file=sys.stderr)
        raise
    shutil.copytree(scripts, root/'measurement-sources')
    fixture = json.loads((root/'fixture.json').read_text())
    assert recovery.digest(root/'bin/current/waf-server') == args.server_sha256
    tag = root.name.rsplit('-', 1)[1]
    namespace = 'owaf-identity-'+tag
    images = json.loads((scripts/'images.lock.json').read_text())
    ca = certificate(root)
    origin = 'https://console.jiro.test:'+str(fixture['admin'])
    idp_port = port()
    provider = 'https://idp.jiro.test:'+str(idp_port)
    issuer = provider+'/realms/openwaf-lab'
    hosts = Path('/etc/hosts')
    with hosts.open('a') as stream:
        stream.write('\n127.0.0.1 console.jiro.test idp.jiro.test application.test portal.test\n')
    client_secret = secrets.token_urlsafe(32)
    provider_password = secrets.token_urlsafe(32)
    provider_otp = secrets.token_urlsafe(15)
    subject = str(uuid.uuid4())
    report = dict(passed=False, origin=origin, issuer=issuer, protocol_client=True, browser_qualification=False,
        package_sha256=args.package_sha256, server_sha256=args.server_sha256,
        business_pilot_started=False, real_operator_delivery_qualified=False, checks={})
    report['guest'] = dict(kernel=platform.release(), architecture=platform.machine(), cpus=os.cpu_count())
    save(root/'identity-fixture.private.json', dict(provider_password=provider_password, otp_secret=provider_otp,
        client_secret=client_secret, subject=subject, origin=origin, issuer=issuer))
    spec = importlib.util.spec_from_file_location('realm_source', scripts/'m4_guest.py')
    realm_source = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(realm_source)
    realm = realm_source.realm(dict(admin_origin=origin, subject=subject, password=provider_password, otp_secret=provider_otp))
    realm['sslRequired'] = 'all'
    realm['clients'][0].update(publicClient=False, secret=client_secret, clientAuthenticatorType='client-secret')
    save(root/'realm.private.json', realm)
    os.chown(root/'realm.private.json', 1000, 1000)
    provider_certs = root/'provider-certs'
    provider_certs.mkdir(mode=0o755)
    provider_certs.chmod(0o755)
    (provider_certs/'cert.pem').write_bytes((ca/'initial.pem').read_bytes()+(ca/'issuer.pem').read_bytes())
    shutil.copyfile(ca/'leaf.key', provider_certs/'key.pem')
    for path in provider_certs.iterdir():
        os.chown(path, 1000, 1000)
        path.chmod(0o600)
    db_environment = root/'database.env'
    db_environment.write_text('MARIADB_ROOT_PASSWORD='+secrets.token_hex(24)+'\nMARIADB_DATABASE=business\nMARIADB_USER=keycloak\nMARIADB_PASSWORD='+secrets.token_hex(24)+'\n')
    db_environment.chmod(0o600)
    credentials = dict(line.split('=', 1) for line in db_environment.read_text().splitlines())
    provider_env = root/'provider.env'
    provider_env.write_text('\n'.join(['KC_DB=mariadb', 'KC_DB_URL=jdbc:mariadb://db:3306/business',
        'KC_DB_USERNAME=keycloak', 'KC_DB_PASSWORD='+credentials['MARIADB_PASSWORD'],
        'KC_BOOTSTRAP_ADMIN_USERNAME=lab-admin', 'KC_BOOTSTRAP_ADMIN_PASSWORD='+provider_password,
        'JAVA_OPTS_KC_HEAP=-Xms128m -Xmx512m'])+'\n')
    provider_env.chmod(0o600)
    relay_name = namespace+'-relay.service'
    cohorts = []
    active = None
    bootstrap = Path('/etc/openwaf/admin-token').read_text().strip()

    def client():
        return Client(origin, provider, root/'trust/root.pem')

    def api(path, data=None):
        return client().api(path, data, bearer=bootstrap)

    def ready():
        deadline = time.monotonic()+180
        while time.monotonic()<deadline:
            try:
                if api('health')['healthy']:
                    return
            except OSError:
                pass
            time.sleep(1)
        raise RuntimeError('HTTPS administration readiness deadline')

    def provider_ready():
        deadline = time.monotonic()+300
        while time.monotonic()<deadline:
            if active and not recovery.inspect(active['idp'])['State']['Running']:
                raise RuntimeError('identity provider exited before readiness')
            try:
                _, data = client().request(issuer+'/.well-known/openid-configuration')
                discovery = json.loads(data)
                assert discovery['issuer'] == issuer
                return
            except OSError:
                pass
            time.sleep(1)
        raise RuntimeError('HTTPS identity provider readiness deadline')

    def start_cohort(label, import_realm):
        nonlocal active
        names = {kind:namespace+'-'+label+'-'+kind for kind in ['db', 'idp']}
        network = namespace+'-'+label+'-net'
        command(['docker', 'network', 'create', '--internal', '--label', 'jiro.identity='+namespace, network])
        common = ['--label', 'jiro.identity='+namespace, '--network', network, '--security-opt', 'no-new-privileges', '--pids-limit', '256']
        volume = names['db']+'-data'
        command(['docker', 'volume', 'create', '--label', 'jiro.identity='+namespace, volume])
        command(['docker', 'create', '--name', names['db'], *common, '--network-alias', 'db', '--memory', '512m',
            '--env-file', db_environment, '--mount', 'type=volume,source='+volume+',target=/var/lib/mysql,volume-nocopy', images['db']['image']])
        command(['docker', 'start', names['db']])
        cohorts.append(names)
        recovery.await_database(names['db'])
        if not import_realm:
            recovery.transfer(['docker', 'exec', '-i', names['db'], 'sh', '-c', 'exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"'],
                root/'provider.source.sql', reading=True, errors_path=root/'restore-db.stderr.private.log')
            for kind in ['schema', 'data']:
                recovery.database_dump(names['db'], root/('provider.restored.'+kind+'.sql'), kind)
                assert recovery.digest(root/('provider.restored.'+kind+'.sql')) == recovery.digest(root/('provider.source.'+kind+'.sql'))
        mounts = ['--mount', 'type=bind,source='+str(provider_certs)+',target=/certs,readonly']
        if import_realm:
            mounts += ['--mount', 'type=bind,source='+str(root/'realm.private.json')+',target=/opt/keycloak/data/import/realm.json,readonly']
        command(['docker', 'create', '--name', names['idp'], *common, '--memory', '1g', '--env-file', provider_env,
            *mounts, images['keycloak']['image'], 'start', '--hostname='+provider, '--http-enabled=false',
            '--https-certificate-file=/certs/cert.pem', '--https-certificate-key-file=/certs/key.pem',
            '--features=step-up-authentication', *(['--import-realm'] if import_realm else [])])
        command(['docker', 'start', names['idp']])
        address = recovery.inspect(names['idp'])['NetworkSettings']['Networks'][network]['IPAddress']
        recovery.run(['systemctl', 'stop', relay_name], check=False)
        command(['systemd-run', '--collect', '--unit='+relay_name, '--property=DynamicUser=yes',
            '/usr/bin/socat', f'TCP-LISTEN:{idp_port},bind=127.0.0.1,reuseaddr,fork,max-children=16', 'TCP:'+address+':8443'])
        active = names
        provider_ready()
        return names

    def tls_fingerprint(host, port_number, context):
        with socket.create_connection(('127.0.0.1', port_number), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secured:
                return hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()

    def traffic(attack=False):
        for host in ['application.test', 'portal.test']:
            url = 'https://'+host+':'+str(fixture['proxy'])+'/?q='+('%3Cscript%3Ealert(1)%3C/script%3E' if attack else 'invoice')
            try:
                _, body = client().request(url)
                assert not attack and body == b'backend-ok'
            except urllib.error.HTTPError as error:
                assert attack and error.code == 403

    def local_login(secret, previous):
        step = max(int(time.time()//30), previous+1)
        while int(time.time()//30)<step:
            time.sleep(.5)
        local = client()
        local.api('login', dict(username='qa-admin', password=fixture['password'], code=otp(secret, step, encoded=True)))
        identity = local.api('me')
        assert identity['strong_authentication'] and identity['role'] == 'administrator'
        return step

    def browser(phase, local_secret='', previous=-1):
        from m4_identity_browser import exercise
        result = exercise(root, scripts, phase, dict(origin=origin, provider=provider,
            password=fixture['password'], local_secret=local_secret, previous_step=previous,
            provider_password=provider_password, provider_secret=provider_otp))
        report.setdefault('browsers', {})[phase] = result
        return result

    try:
        for image in [images['db']['image'], images['keycloak']['image']]:
            if recovery.run(['docker', 'image', 'inspect', image], check=False).returncode != 0:
                command(['docker', 'pull', image], timeout=900)
        command(['systemctl', 'stop', 'openwaf.service'])
        leaf(root, ca, 'initial')
        shutil.copyfile(ca/'leaf.key', root/'tls/key.pem')
        identity = pwd.getpwnam('openwaf')
        os.chown(root/'tls/key.pem', 0, identity.pw_gid)
        (root/'tls/key.pem').chmod(0o640)
        management_tls = root/'admin-tls'
        management_tls.mkdir(mode=0o750)
        os.chown(management_tls, 0, identity.pw_gid)
        for name in ['cert.pem', 'key.pem']:
            shutil.copyfile(root/'tls'/name, management_tls/name)
            os.chown(management_tls/name, 0, identity.pw_gid)
            (management_tls/name).chmod(0o640)
        secret_file = root/'client-secret'
        secret_file.write_text(client_secret)
        os.chown(secret_file, 0, identity.pw_gid)
        secret_file.chmod(0o640)
        authentication = dict(origin=origin, passkey_rp_id='console.jiro.test',
            oidc=dict(issuer=issuer, client_id='openwaf', client_secret_file=str(secret_file), required_acr='2'))
        save(root/'authentication.json', authentication)
        os.chown(root/'authentication.json', 0, identity.pw_gid)
        (root/'authentication.json').chmod(0o640)
        fixture['m3_origin'] = origin
        helper.set_services(root, fixture, 'current')
        override = Path('/etc/systemd/system/openwaf.service.d/99-m2-operational.conf')
        text = override.read_text().replace('-auth-config=', f'-admin-tls-cert={management_tls}/cert.pem -admin-tls-key={management_tls}/key.pem -tls-reload-interval=1s -auth-config=')
        text += f'Environment=SSL_CERT_FILE={root}/trust/root.pem\n'
        override.write_text(text)
        command(['systemctl', 'daemon-reload'])
        command(['systemctl', 'start', 'openwaf.service'])
        ready()
        context = ssl.create_default_context(cafile=str(root/'trust/root.pem'))
        first_leaf = tls_fingerprint('console.jiro.test', fixture['admin'], context)
        for host, trust in [('console.jiro.test', ssl.create_default_context()), ('wrong.jiro.test', context)]:
            try:
                tls_fingerprint(host, fixture['admin'], trust)
                raise AssertionError('invalid TLS trust or hostname accepted')
            except ssl.SSLCertVerificationError:
                pass
        report['checks']['tls_untrusted_and_wrong_name_rejected'] = True
        leaf(root, ca, 'expired')
        try:
            api('certificates/reload', {})
            raise AssertionError('expired certificate activated')
        except urllib.error.HTTPError as error:
            assert error.code == 503
        assert tls_fingerprint('console.jiro.test', fixture['admin'], context) == first_leaf
        assert tls_fingerprint('application.test', fixture['proxy'], context) == first_leaf
        leaf(root, ca, 'expiring')
        api('certificates/reload', {})
        try:
            warning = api('health')
        except urllib.error.HTTPError as error:
            warning = json.loads(error.read())
        assert not warning['healthy'] and not warning['checks']['certificate_healthy']
        traffic()
        report['checks']['expiring_certificate_degraded_while_tls_valid'] = True
        leaf(root, ca, 'renewed')
        api('certificates/reload', {})
        renewed = hashlib.sha256(ssl.PEM_cert_to_DER_cert((ca/'renewed.pem').read_text())).hexdigest()
        deadline = time.monotonic()+30
        while tls_fingerprint('application.test', fixture['proxy'], context) != renewed:
            assert time.monotonic()<deadline
            time.sleep(.5)
        ready()
        report['checks']['expired_reload_retained_valid_and_renewal_activated'] = True
        leaf(root, ca, 'expiring', target='admin-tls')
        deadline = time.monotonic()+30
        while True:
            try:
                warning = api('health')
            except urllib.error.HTTPError as error:
                warning = json.loads(error.read())
            if not warning['checks']['administration_certificate_healthy']:
                break
            assert time.monotonic()<deadline
            time.sleep(.5)
        assert warning['ready'] and warning['checks']['certificate_healthy']
        traffic()
        leaf(root, ca, 'expired', target='admin-tls')
        deadline = time.monotonic()+30
        while not api('status')['administration_certificate'].get('last_error'):
            assert time.monotonic()<deadline
            time.sleep(.5)
        _, metrics = client().request(origin+'/api/v1/metrics', bearer=bootstrap)
        assert b'openwaf_admin_tls_expiring 1\n' in metrics and b'openwaf_admin_tls_healthy 0\n' in metrics
        leaf(root, ca, 'renewed', target='admin-tls')
        ready()
        assert tls_fingerprint('console.jiro.test', fixture['admin'], context) == renewed
        report['checks']['administration_certificate_warning_rejection_and_recovery'] = True
        source = start_cohort('source', True)
        keys_before = public_keys(json.loads(client().request(issuer+'/protocol/openid-connect/certs')[1]))
        save(root/'provider.source.keys.json', keys_before)
        directory = api('accounts')
        api('accounts/oidc', dict(revision=directory['revision'], username='qa-viewer', subject=subject, reason='Owned HTTPS provider binding'))
        directory = api('accounts')
        api('accounts', dict(revision=directory['revision'], username='qa-viewer', role='viewer', disabled=False,
            password='', access=dict(application_ids=['qa-0']), reason='Owned identity scope qualification'))
        report['source_sso'] = client().sso(provider_password, provider_otp)
        if args.browser:
            browser('source')
        local = client()
        local.api('login', dict(username='qa-admin', password=fixture['password']))
        enrolled = local.api('me/mfa/setup', dict(password=fixture['password']))
        step = int(time.time()//30)
        local.api('me/mfa/enable', dict(password=fixture['password'], code=otp(enrolled['secret'], step, encoded=True)))
        policy = api('security-policy')
        api('security-policy', dict(revision=policy['revision'], require_admin_mfa=True, reason='Owned local recovery enforcement'))
        command(['docker', 'stop', source['idp']])
        command(['systemctl', 'restart', 'openwaf.service'])
        ready()
        step = local_login(enrolled['secret'], step)
        traffic()
        if args.browser:
            step = browser('outage', enrolled['secret'], step)['local_step']
        try:
            client().sso(provider_password, provider_otp)
            raise AssertionError('stopped provider accepted SSO')
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        report['checks']['provider_outage_local_mfa_and_traffic'] = True
        command(['docker', 'start', source['idp']])
        provider_ready()
        traffic(True)
        report['host_observations'] = {'source': host_snapshot(root/'bin/current/waf-server', root/'state/policy.json', args.server_sha256)}
        assert report['host_observations']['source']['passed'], 'source service observation failed'
        save(root/'host-source.json', report['host_observations']['source'])
        command(['systemctl', 'stop', 'openwaf.service', fixture['events_unit']])
        command([root/'bin/current/waf-admin', 'backup', '-config', root/'state/policy.json',
            '-event-db', root/'state/events.db', '-collector-db', root/'collector/events.db',
            '-binary', root/'bin/current/waf-server', '-admin-token-file', '/etc/openwaf/admin-token', '-out', root/'waf-checkpoint'])
        command(['docker', 'stop', source['idp']])
        for kind in ['full', 'schema', 'data']:
            recovery.database_dump(source['db'], root/('provider.source'+('' if kind=='full' else '.'+kind)+'.sql'), kind)
        command(['docker', 'stop', source['db']])
        assets = root/'restored-assets'
        assets.mkdir(mode=0o750)
        os.chown(assets, 0, identity.pw_gid)
        assets.chmod(0o750)
        for name, source_path in [('cert.pem', root/'tls/cert.pem'), ('key.pem', root/'tls/key.pem'),
            ('root.pem', root/'trust/root.pem'), ('client-secret', secret_file), ('admin-token', Path('/etc/openwaf/admin-token')),
            ('event-token', root/'event-token'), ('audit-token', root/'audit-token')]:
            shutil.copyfile(source_path, assets/name)
            os.chown(assets/name, 0, identity.pw_gid)
            (assets/name).chmod(0o600 if name.endswith('token') else 0o640)
        report['asset_sha256'] = {p.name:recovery.digest(p) for p in assets.iterdir()}
        authentication['oidc']['client_secret_file'] = str(assets/'client-secret')
        save(assets/'authentication.json', authentication)
        os.chown(assets/'authentication.json', 0, identity.pw_gid)
        (assets/'authentication.json').chmod(0o640)
        restored = root/'restored'
        command([root/'bin/current/waf-admin', 'restore', '-backup', root/'waf-checkpoint', '-out', restored])
        restored.chmod(0o750)
        os.chown(restored, 0, identity.pw_gid)
        os.chown(restored/'bin', 0, identity.pw_gid)
        (restored/'bin').chmod(0o750)
        os.chown(restored/'bin/waf-server', 0, identity.pw_gid)
        (restored/'bin/waf-server').chmod(0o750)
        for path in [restored/'state', *(restored/'state').rglob('*')]:
            os.chown(path, identity.pw_uid, identity.pw_gid)
        (root/'tls').rename(root/'source-tls-retained')
        management_tls.rename(root/'source-admin-tls-retained')
        secret_file.rename(root/'source-client-secret-retained')
        text = text.replace(str(root/'state'), str(restored/'state')).replace(str(root/'bin/current/waf-server'), str(restored/'bin/waf-server'))
        text = text.replace(str(root/'tls/cert.pem'), str(assets/'cert.pem')).replace(str(root/'tls/key.pem'), str(assets/'key.pem'))
        text = text.replace(str(management_tls/'cert.pem'), str(assets/'cert.pem')).replace(str(management_tls/'key.pem'), str(assets/'key.pem'))
        text = text.replace(str(root/'authentication.json'), str(assets/'authentication.json')).replace(str(root/'trust/root.pem'), str(assets/'root.pem'))
        for name in ['event-token', 'audit-token']:
            text = text.replace(str(root/name), str(assets/name))
        text += 'LoadCredential=admin-token:'+str(assets/'admin-token')+'\n'
        override.write_text(text)
        for kind, token_name in [('events', 'event-token'), ('audit', 'audit-token')]:
            unit_path = Path('/etc/systemd/system', fixture[kind+'_unit'])
            rendered = unit_path.read_text().replace(str(root/token_name), str(assets/token_name))
            if kind == 'events':
                rendered = relocate_collector_unit(rendered, root, restored)
            unit_path.write_text(rendered)
        (provider_certs/'cert.pem').write_bytes((assets/'cert.pem').read_bytes())
        new = start_cohort('restored', False)
        assert set(new.values()).isdisjoint(source.values())
        command(['systemctl', 'daemon-reload'])
        command(['systemctl', 'restart', fixture['audit_unit']])
        command(['systemctl', 'start', fixture['events_unit'], 'openwaf.service'])
        ready()
        recovery.await_executable('openwaf.service', restored/'bin/waf-server', args.server_sha256)
        keys_after = public_keys(json.loads(client().request(issuer+'/protocol/openid-connect/certs')[1]))
        save(root/'provider.restored.keys.json', keys_after)
        assert keys_before == keys_after
        report['checks']['provider_signing_keys_and_database_restored'] = True
        report['restored_sso'] = client().sso(provider_password, provider_otp)
        step = local_login(enrolled['secret'], step)
        assert api('security-policy')['require_admin_mfa']
        traffic()
        traffic(True)
        if args.browser:
            browser('restored')
            step = browser('restored-local', enrolled['secret'], step)['local_step']
            report['browser_qualification'] = True
        deadline = time.monotonic()+90
        while time.monotonic()<deadline:
            status = api('status')
            if status['storage']['export']['pending_records'] == status['audit_export']['pending_records'] == 0:
                break
            time.sleep(.5)
        assert status['storage']['healthy'] and status['storage']['export']['healthy']
        report['host_observations']['restored'] = host_snapshot(restored/'bin/waf-server', restored/'state/policy.json', args.server_sha256)
        assert report['host_observations']['restored']['passed'], 'restored service observation failed'
        save(root/'host-restored.json', report['host_observations']['restored'])
        report['checks']['restored_local_mfa_enforcement_and_traffic'] = True
        report.update(status=status, source_containers=source, restored_containers=new,
            public_keys_sha256=hashlib.sha256(json.dumps(keys_after, sort_keys=True).encode()).hexdigest(), passed=True)
        shutil.copyfile(override, root/'restored-gateway.service')
        for kind in ['events', 'audit']:
            shutil.copyfile(Path('/etc/systemd/system', fixture[kind+'_unit']), root/('restored-'+kind+'.service'))
    finally:
        command(['systemctl', 'stop', 'openwaf.service', *fixture['units']])
        recovery.run(['systemctl', 'stop', relay_name], check=False)
        for names in cohorts:
            for kind in ['idp', 'db']:
                recovery.run(['docker', 'stop', names[kind]], check=False)
        if not report['passed']:
            journal = []
            for unit in ['openwaf.service', fixture['events_unit'], fixture['audit_unit']]:
                journal.append(recovery.run(['journalctl', '-u', unit, '-n', '40', '--no-pager'], check=False).stdout)
            (root/'identity-diagnostic.private.log').write_text('\n'.join(journal))
            if active:
                (root/'provider-diagnostic.private.log').write_text(recovery.run(['docker', 'logs', '--tail', '60', active['idp']], check=False).stdout)
        save(root/'identity-report.json', report)
        archive_path = root/'identity-evidence.private.tar.gz'
        with tarfile.open(archive_path, 'w:gz') as archive:
            for path in root.iterdir():
                directories = ['authority', 'trust', 'source-tls-retained', 'source-admin-tls-retained', 'restored-assets', 'state', 'collector', 'audit', 'waf-checkpoint', 'restored', 'measurement-sources']
                if (path.name != archive_path.name and path.is_file()) or path.name in directories:
                    archive.add(path, arcname=path.name)
        archive_path.chmod(0o600)
        qualifier = pwd.getpwnam('qualifier')
        os.chown(archive_path, qualifier.pw_uid, qualifier.pw_gid)
        report['capture_sha256'] = recovery.digest(archive_path)
    print(json.dumps(report))


if __name__ == '__main__':
    main()
