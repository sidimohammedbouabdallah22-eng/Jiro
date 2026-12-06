"""Paced ERP and storefront journeys in the owned qualification fixture."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import random
import threading
import time
from urllib.parse import urlsplit

from joint_business_lab import sha
from peak_business import business_workers


LANES = ('upload', 'storefront', 'attacker', 'second-attacker')


def route_path(url):
    route = urlsplit(url)
    return route.path + ('?' + route.query if route.query else '')


def schedule(erp_users, shop_users, seconds):
    """Return a replayable mix with one in-flight operation per modeled user."""
    randomizer = random.Random(421)
    tasks = []
    for app, count, period in [('dolibarr', erp_users, 20), ('prestashop', shop_users, 10)]:
        for user in range(count):
            offset = (user + .5) * period / count
            step = user % 3
            while offset < seconds:
                tasks.append((offset, app, user, step))
                offset += period * randomizer.uniform(.8, 1.2)
                step += 1
    return sorted(tasks)


def endpoints(lab):
    invoice, ref = lab.business_invoice
    customer = lab.business_customer

    def customer_ok(status, body):
        try:
            return status == 200 and int(json.loads(body)['id']) == customer
        except (ValueError, TypeError, KeyError):
            return False

    def product_ok(status, body):
        return status == 200 and b'OpenWAF Qualification Product' in body

    def storefront_ok(status, body):
        return status == 200 and b'<html' in body[:8192].lower()

    routes = lab.browser_fixture['routes']
    headers = {'DOLAPIKEY': lab.browser_fixture['apiKey']}
    return {
        'dolibarr': [
            (f'/api/index.php/invoices/{invoice}', headers, lambda code, body: code == 200 and ref.encode() in body),
            (f'/api/index.php/thirdparties/{customer}', headers, customer_ok),
            ('/index.php', {}, storefront_ok),
        ],
        'prestashop': [
            (route_path(routes['product']), {}, product_ok),
            ('/', {}, storefront_ok),
            (route_path(routes['search']), {}, storefront_ok),
        ],
    }


def controlled_warmup(lab):
    for app, choices in endpoints(lab).items():
        for index, (path, headers, validate) in enumerate(choices):
            lab.timing.role = 'warmup'
            status, body = lab.send(app, 'scale-warmup', 'GET', path, headers=headers, validate=validate)
            if not validate(status, body):
                raise AssertionError(f'{app} warmup route {index} returned {status} or unexpected content')


def _source(lab, app, shared, user):
    if shared:
        return 'upload'
    return LANES[(user + int(app == 'prestashop')) % len(LANES)]


def run_replay(lab, plan, shared, name, stop, errors, direct=False, opening_wave=False):
    """Replay fixed arrival times and account for every request skipped by the driver."""
    selected = endpoints(lab)
    start = time.perf_counter()
    work = {}
    skipped = Counter()
    offered = Counter(app for _, app, _, _ in plan)
    records = []
    lock = threading.Lock()

    def send(app, user, step, due):
        choices = selected[app]
        path, headers, validate = choices[step % len(choices)]
        if opening_wave:
            if app == 'dolibarr':
                path, headers, validate = choices[2]
            else:
                path = route_path(lab.browser_fixture['routes']['login'])
                _, headers, validate = choices[1]
        counter = time.perf_counter()
        row = dict(app=app, user=user, operation=step % len(choices), code=0, valid=False)
        try:
            if direct:
                target = lab.fixture[app]['ports']['app']
                hostname = 'erp.joint.test' if app == 'dolibarr' else 'shop.joint.test'
                connection = http.client.HTTPConnection('127.0.0.1', target, timeout=15)
                try:
                    connection.request('GET', path, headers={
                        'Host': f'{hostname}:{lab.ports["proxy"]}', 'User-Agent': 'Jiro owned capacity test',
                        **headers})
                    response = connection.getresponse()
                    status, body = response.status, response.read((2 << 20) + 1)
                    assert len(body) <= 2 << 20
                finally:
                    connection.close()
            else:
                lab.timing.due = due
                lab.timing.lane = _source(lab, app, shared, user)
                lab.timing.role = 'scale'
                lab.timing.sequence = f'{name}:{user}:{step}'
                status, body = lab.send(app, name, 'GET', path, headers=headers, validate=validate)
            row.update(code=status, valid=validate(status, body))
        except (OSError, ValueError, AssertionError, http.client.HTTPException) as error:
            row['error'] = type(error).__name__
            errors.append(type(error).__name__)
        finally:
            end = time.perf_counter()
            row.update(start_delay_ms=(counter - due) * 1000,
                       scheduled_ms=(end - due) * 1000, service_ms=(end - counter) * 1000)
            with lock:
                records.append(row)

    with ThreadPoolExecutor(max_workers=48) as executor:
        for offset, app, user, step in plan:
            due = start + offset
            if stop.wait(max(0, due - time.perf_counter())):
                skipped[app] += 1
                continue
            work = {identity: future for identity, future in work.items() if not future.done()}
            if (app, user) in work or len(work) >= 48:
                skipped[app] += 1
                continue
            work[(app, user)] = executor.submit(send, app, user, step, due)
        for future in work.values():
            future.result()
    return dict(offered=offered, skipped=skipped, rows=records, wall_seconds=time.perf_counter()-start)


def summary(replay):
    result = {}
    for app, offered in replay['offered'].items():
        rows = [row for row in replay['rows'] if row['app'] == app]
        skipped = replay['skipped'].get(app, 0)
        assert offered == len(rows) + skipped
        successful = [row for row in rows if row['valid']]
        durations = sorted(row['scheduled_ms'] for row in successful)
        p95 = round(durations[(len(durations) * 95 - 1) // 100], 3) if durations else None
        delays = sorted(row['start_delay_ms'] for row in rows)
        p95_dispatch = round(delays[(len(delays) * 95 - 1) // 100], 3) if delays else None
        statuses = Counter(str(row['code']) for row in rows)
        result[app] = dict(offered=offered, dispatched=len(rows), skipped=skipped, status=statuses,
                           valid=len(successful), p95_ms=p95, p95_dispatch_ms=p95_dispatch,
                           passed=p95 is not None and p95 <= 2000 and len(successful) >= offered * .99)
    return result


def phase_workers(lab, stop, name, erp_users, shop_users, seconds, shared, errors):
    path = lab.out / f'{name}-users.json'

    def drive():
        try:
            result = run_replay(lab, schedule(erp_users, shop_users, seconds), shared, name, stop, errors)
            path.write_text(json.dumps(result))
        except Exception as error:
            errors.append(type(error).__name__)

    workers = [threading.Thread(target=drive, daemon=True)]
    # The small marker probes use the identical path-access fixture as the peak screen.
    workers += business_workers(lab, stop, time.monotonic() + seconds, 1, errors, markers_only=True)
    return workers


def localized_customer_note(tag, elapsed_seconds):
    return f'Bon de livraison pour Société Érable {tag} {elapsed_seconds}'


def business_writes(lab, stop, name, seconds, errors):
    """Update one disposable customer note and verify it through a separate read."""
    path = f'/api/index.php/thirdparties/{lab.business_customer}'
    headers = {'DOLAPIKEY': lab.browser_fixture['apiKey']}
    lab.timing.role = 'erp-write'
    evidence = []

    def read(note):
        status, body = lab.send('dolibarr', name, 'GET', path, headers=headers)
        assert status == 200
        customer = json.loads(body)
        assert int(customer['id']) == lab.business_customer
        value = customer.get('note_public') or ''
        if note is not None:
            assert note == value
        return value

    def write(note):
        # Send direct UTF-8 so the WAF inspects the same international text
        # that the application stores and returns.
        body = json.dumps(dict(note_public=note), ensure_ascii=False).encode('utf-8')
        status, _ = lab.send('dolibarr', name, 'PUT', path,
                             body=body, headers=headers)
        assert status == 200

    original = None
    try:
        original = read(None)
        epoch = time.monotonic()
        for index in range(0, seconds, 60):
            if stop.wait(max(0, epoch + index + 10 - time.monotonic())):
                break
            start = time.perf_counter()
            note = localized_customer_note(lab.tag, index)
            write(note)
            read(note)
            evidence.append(dict(index=index // 60, readback_verified=True,
                                 elapsed_ms=(time.perf_counter() - start) * 1000))
    except Exception as error:
        errors.append(type(error).__name__)
    finally:
        restored = False
        if original is not None:
            try:
                write(original)
                read(original)
                restored = True
            except Exception as error:
                errors.append(type(error).__name__)
        (lab.out / (name + '-writes.json')).write_text(json.dumps(dict(writes=evidence, restored=restored)))


def scale(lab, phase, proxies, controls):
    profiles = [
        ('scale-half', 50, 25, False),
        ('scale-target', 100, 50, False),
        ('scale-target-nat', 100, 50, True),
        ('scale-double', 200, 100, False),
        ('scale-quadruple', 400, 200, False),
    ]
    for name, erp, shop, shared in profiles:
        phase(lab, proxies, name, controls, shared, 4, seconds=60, user_mix=(erp, shop))
        facts = lab.report['phases'][-1]
        facts['qualified'] = (all(app['passed'] for app in facts['users'].values())
                              and facts['responsiveness_passed'] and facts['coverage_passed']
                              and facts['resource_budget_passed'] and not facts['errors']
                              and facts['proxy_errors'] == 0 and facts['latency']['navigation_p95_ms'] <= 2000)
        lab.save()
        # Keep the ramp bounded after a failed above-target step.
        if erp > 100 and not facts['qualified']:
            break

    targets = [facts for facts in lab.report['phases'] if facts['user_mix'] == (100, 50)]
    assert len(targets) == 2
    lab.report['target_qualified'] = all(facts['qualified'] for facts in targets)
    lab.report['candidate_browser_passed'] = all(facts['browser_passed'] for facts in lab.report['phases'])
    lab.report['scale_controls'] = {}

    def control(name, plan, direct, opening=False):
        errors = []
        replay = run_replay(lab, plan, True if opening else False, name, threading.Event(),
                            errors, direct=direct, opening_wave=opening)
        content = json.dumps(replay).encode()
        (lab.out / (name + '.json')).write_bytes(content)
        lab.report['scale_controls'][name] = dict(users=summary(replay), errors=errors,
                                                  sha256=sha(content), seconds=replay['wall_seconds'])
        print(name, json.dumps(lab.report['scale_controls'][name]['users']), flush=True)
        lab.save()

    # Keep one browser-free pair at the first failing distributed rate, or at the measured ceiling.
    distributed = [facts for facts in lab.report['phases'] if not facts['shared_nat']]
    boundary = next((facts for facts in distributed if not facts['qualified']), distributed[-1])
    lab.report['control_reference'] = boundary['name']
    plan = schedule(*boundary['user_mix'], 30)
    control('boundary-direct', plan, direct=True)
    control('boundary-protected', plan, direct=False)

    opening = [(i * 10 / 150, 'dolibarr' if i % 3 else 'prestashop', i, 0) for i in range(150)]
    control('opening-wave', opening, direct=False, opening=True)
    lab.report['opening_wave_qualified'] = all(item['passed'] for item in
        lab.report['scale_controls']['opening-wave']['users'].values())
