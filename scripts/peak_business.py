"""Bounded legitimate requests and durable receipt checks for the owned browser lab."""
from collections import Counter
import json
import sqlite3
import tarfile
import threading
import time
from urllib.parse import urlsplit

from joint_business_lab import sha


def business_workers(lab, stop, deadline, rate, errors, markers_only=False):
    """Schedule reads on fixed offsets so slow responses cannot inflate offered load."""
    product = urlsplit(lab.browser_fixture['routes']['product'])
    product_path = product.path + ('?' + product.query if product.query else '')
    invoice_id, invoice_ref = lab.business_invoice
    apps = {
        'dolibarr': (f'/api/index.php/invoices/{invoice_id}', {'DOLAPIKEY': lab.browser_fixture['apiKey']},
                     invoice_ref.encode()),
        'prestashop': (product_path, {}, b'OpenWAF Qualification Product'),
    }
    started = time.monotonic()
    worker_count = 4
    phase_name = lab.report['active_phase']['name']

    def drive(app, worker, marker=False):
        path, headers, expected = apps[app]
        lab.timing.role = 'marker' if marker else 'business'
        lab.timing.lane = ('upload' if app == 'dolibarr' or phase_name == 'business-shared-source'
                           else 'storefront')
        if marker:
            path, headers = '/jiro-peak-marker', {}
        spacing = 10 if marker else worker_count / rate
        due = started + (2 if marker else worker / rate)
        sequence = 0
        while due < deadline:
            if stop.wait(max(0, due - time.monotonic())) or time.monotonic() >= deadline:
                return
            lab.timing.due = time.perf_counter() + due - time.monotonic()
            lab.timing.sequence = f'{phase_name}:{app}:{worker}:{sequence}'
            try:
                lab.send(app, phase_name, 'GET', path, headers=headers,
                         validate=lambda status, body: status == 403 if marker
                         else status == 200 and expected.lower() in body.lower())
            except Exception as error:
                errors.append(type(error).__name__)
            sequence += 1
            due += spacing
            while due < time.monotonic():
                due += spacing

    workers = (worker_count,) if markers_only else range(worker_count + 1)
    return [threading.Thread(target=drive, args=(app, worker, worker == worker_count), daemon=True)
            for app in apps for worker in workers]


def assess_business(rows, errors, rate, seconds):
    result = {}
    for app in ('dolibarr', 'prestashop'):
        reads = [row for row in rows if row['app'] == app and row['role'] == 'business']
        markers = [row for row in rows if row['app'] == app and row['role'] == 'marker']
        latencies = sorted(row['scheduled_ms'] for row in reads)
        p95 = round(latencies[(len(latencies) * 95 - 1) // 100], 3) if latencies else None
        result[app] = dict(
            offered_rps=rate, requests=len(reads), markers=len(markers), read_p95_ms=p95,
            read_statuses=dict(Counter(row['status'] for row in reads)),
            invalid_reads=sum(not row['valid'] for row in reads),
            passed=bool(markers and latencies and p95 <= 2000 and len(reads) >= .9 * rate * seconds
                        and all(row['valid'] for row in reads + markers)))
    return dict(applications=result, passed=not errors and all(row['passed'] for row in result.values()))


def verify_delivery(out, rows, report):
    """Match controlled denials by request ID and reconcile all retained events."""
    archive_path = out / 'databases.tar'
    assert sha(archive_path.read_bytes()) == report['capture']['sha256']
    databases = {}
    try:
        with tarfile.open(archive_path) as archive:
            assert sorted(archive.getnames()) == ['collector.db', 'events.db']
            for member in archive:
                assert member.isfile() and member.size <= 128 << 20
                db = sqlite3.connect(':memory:')
                databases[member.name] = db
                db.deserialize(archive.extractfile(member).read())
                assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        sender, collector = databases['events.db'], databases['collector.db']
        local = dict(sender.execute('SELECT id,data FROM events'))
        assert local == dict(collector.execute('SELECT id,data FROM collected_events'))
        events = [json.loads(data) for data in local.values()]
        markers = [event for event in events if event.get('path') == '/jiro-peak-marker']
        expected = Counter((row['app'], row['request_id']) for row in rows
                           if row['role'] == 'marker' and row['status'] == 403)
        assert expected and all(request_id and count == 1 for (_, request_id), count in expected.items())
        assert expected == Counter((event['application_id'], event['id']) for event in markers)
        assert all(event['status'] == 403 and event.get('occurrences', 1) == 1 for event in markers)
        occurrences = sum(max(1, event.get('occurrences', 1)) for event in events)
        assert collector.execute('SELECT records,occurrences FROM collector_totals').fetchone() == (len(local), occurrences)
        assert sender.execute('SELECT count(*) FROM export_outbox').fetchone() == (0,)
        storage = report['final_status']['storage']
        assert storage['stored'] == storage['export']['acked_records'] == len(local)
        assert storage['committed_occurrences'] == storage['export']['acked_occurrences'] == occurrences
        assert report['spool_after']['files'] == 0
        return dict(records=len(local), occurrences=occurrences, controlled_denials=len(markers))
    finally:
        for db in databases.values():
            db.close()
