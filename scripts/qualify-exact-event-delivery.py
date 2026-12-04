"""Exercise the release-image gateway and collector with local acknowledged-export faults."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(url, body=None, headers=None):
    req = urllib.request.Request(url, body, headers or {})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=3) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_for(check, message, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if result := check():
                return result
        except (ConnectionError, urllib.error.URLError):
            pass
        time.sleep(0.1)
    raise RuntimeError(message)


@contextmanager
def serve(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def process(command, area, name):
    with (area / f"{name}.log").open("w+") as log:
        worker = subprocess.Popen(command, cwd=area, stdout=log, stderr=log)
        try:
            yield
        finally:
            if worker.poll() is None:
                worker.terminate()
                try:
                    worker.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait()
                    raise
            if worker.returncode != 0:
                log.seek(0)
                raise RuntimeError(f"{name} exited with status {worker.returncode}\n{log.read(4096)}")


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"isolated event-delivery fixture\n")


def qualify(binaries, area):
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=binaries, check=True)
    admin_token = secrets.token_hex(32)
    ingest_token = secrets.token_hex(32)
    for name, value in (("admin", admin_token), ("ingest", ingest_token)):
        path = area / name
        path.touch(mode=0o600)
        path.write_text(value)
    sockets = [socket.socket() for _ in range(3)]
    try:
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        gateway_port, admin_port, collector_port = [s.getsockname()[1] for s in sockets]
    finally:
        for listener in sockets:
            listener.close()
    gateway_url, admin_url, collector_url = [f"http://127.0.0.1:{p}" for p in (gateway_port, admin_port, collector_port)]
    lock = threading.Lock()
    phase = "outage"
    withheld_ids = set()
    retried_ids = set()
    blocks, detections = 12, 3
    event_count = blocks + detections

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal phase
            size = int(self.headers.get("Content-Length", "0"))
            if self.path != "/v1/events" or not 0 < size <= 1 << 20 or self.headers.get("Authorization") != "Bearer " + ingest_token:
                self.send_error(400)
                return
            body = self.rfile.read(size)
            with lock:
                if phase in ("outage", "hold"):
                    self.send_error(503)
                    return
                should_withhold = phase == "lose_ack"
            status, result = request(collector_url + self.path, body, {"Content-Type": "application/json", "Authorization": "Bearer " + ingest_token})
            if status == 200:
                ids = set(json.loads(result)["acked_ids"])
                with lock:
                    if should_withhold:
                        withheld_ids.update(ids)
                        phase = "hold"
                    else:
                        retried_ids.update(ids)
                if should_withhold:
                    self.close_connection = True
                    return
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(result)

    def system(path):
        status, body = request(admin_url + "/api/v1/" + path, headers={"Authorization": "Bearer " + admin_token})
        require(status == 200, f"management {path} returned HTTP {status}")
        return json.loads(body)

    def exporter():
        return system("status")["storage"]["export"]

    def retained():
        return {e["id"]: e["action"] for e in system("events/search")["items"]}

    def online():
        return system("health")["ready"]

    def collector_online():
        return request(collector_url + "/v1/notifications/status", headers={"Authorization": "Bearer " + ingest_token})[0] == 200

    def hit(path, expected):
        status, body = request(gateway_url + path, headers={"Host": "shop.example.test", "User-Agent": "Jiro qualification fixture"})
        require(status == expected, f"{path} returned HTTP {status}, expected {expected}")
        if expected == 200:
            require(body == b"isolated event-delivery fixture\n", "origin response changed")

    with serve(Backend) as backend, serve(Relay) as relay:
        policy = {
            "schema_version": 1, "revision": 1, "name": "Qualification fixture", "application_id": "primary",
            "upstream": backend, "mode": "enforcing", "paranoia": 1, "inbound_threshold": 5,
            "outbound_threshold": 4, "request_limit": 1 << 20, "response_limit": 1 << 20,
            "custom_rules": """SecRule REQUEST_URI "@streq /fixture-detected" "id:10002,phase:1,pass,log,msg:'Fixture observation'" """,
            "path_access_rules": [{"id": "fixture", "match": "exact", "path": "/fixture-denied", "method": "*", "action": "deny_log"}],
        }
        (area / "policy.json").write_text(json.dumps(policy))
        gateway = [str(binaries / "waf-server"), "-config=policy.json", "-admin-token-file=admin", "-event-export-token-file=ingest",
                   f"-listen=127.0.0.1:{gateway_port}", f"-admin=127.0.0.1:{admin_port}", "-event-export-url=" + relay + "/v1/events"]
        collector = [str(binaries / "event-collector"), f"-listen=127.0.0.1:{collector_port}", "-db=collector.db", "-db-mib=8", "-token-file=ingest"]
        with process(gateway, area, "gateway-before"):
            wait_for(online, "gateway never became ready")
            for _ in range(blocks):
                hit("/fixture-denied", 403)
            for _ in range(detections):
                hit("/fixture-detected", 200)
            for _ in range(30):
                hit("/", 200)
            original_ids = retained()
            initial = exporter()
            recorded = list(original_ids.values())
            require(recorded.count("blocked") == blocks and recorded.count("detected") == detections and initial["pending_records"] == event_count,
                    f"local/export accounting differs: actions={recorded}, pending={initial['pending_records']}")
            require(initial["acked_records"] == 0 and online(), "outage advanced checkpoint or removed readiness")

        with process(gateway, area, "gateway-after"):
            wait_for(online, "gateway restart did not recover")
            require(retained() == original_ids and exporter()["pending_records"] == event_count, "restart lost pending or retained events")
            with process(collector, area, "collector-before"):
                wait_for(collector_online, "collector did not initialize")
                with lock:
                    phase = "lose_ack"

                def receipt_withheld():
                    with lock:
                        return bool(withheld_ids)

                wait_for(receipt_withheld, "collector did not commit an acknowledgement to withhold")
                require(exporter()["pending_records"] == event_count, "sender checkpoint advanced without receipt")
            with process(collector, area, "collector-after"):
                wait_for(collector_online, "collector restart did not recover")
                with lock:
                    phase = "healthy"

                def delivered():
                    state = exporter()
                    return state if state["acked_records"] == event_count and state["pending_records"] == 0 else None

                final = wait_for(delivered, "sender did not reconcile after collector restart")
                require(final["acked_occurrences"] == event_count and initial["source_id"] == final["source_id"], "source identity or counts changed")
                with lock:
                    require(withheld_ids and withheld_ids <= retried_ids, "the event IDs with lost receipt were never retried")
                require(retained() == original_ids, "event IDs changed during accounting")
                hit("/", 200)

        admin = str(binaries / "waf-admin")
        def command(*args):
            return json.loads(subprocess.check_output([admin, *args], cwd=area, text=True))["result"]

        manifest = command("backup", "-config", "policy.json", "-collector-db", "collector.db", "-out", "checkpoint")
        command("verify", "-backup", "checkpoint")
        command("restore", "-backup", "checkpoint", "-out", "restored")
        recovered = command("inspect", "-config", "restored/state/policy.json", "-event-db", "restored/state/events.db",
                            "-collector-db", "restored/state/collector.db")
        original = manifest["state"]
        require(recovered["events"] == original["events"] and recovered["collector"] == original["collector"], "backup changed delivery receipts")
        require(recovered["collector"]["committed_records"] == recovered["collector"]["committed_occurrences"] == event_count,
                "collector lost or duplicated receipts")
        print(json.dumps({"ordinary_requests_during_outage": 30, "local_records": len(original_ids),
                          "outbox_before_restart": initial["pending_records"], "lost_receipt_records": len(withheld_ids),
                          "sender_acknowledged": final["acked_records"], "collector_records": recovered["collector"]["committed_records"],
                          "restored_accounting_matches": True}))
        print("PASS: outage isolation, durable retry, sender and collector restart, deduplication and coordinated restore")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="jiro-exact-delivery-") as scratch:
        qualify(Path(sys.argv[1]).resolve(), Path(scratch))
