"""Qualify reviewed policy changes against an owned Dolibarr/PrestaShop lab."""

import argparse
import contextlib
import hashlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


PRODUCT = "OpenWAF Qualification Product"
RULE = 948998
SEARCH = "/search?" + urllib.parse.urlencode({"s": PRODUCT})
NEIGHBOR = "/?" + urllib.parse.urlencode({"s": PRODUCT})
ERP_SEARCH = "/index.php?" + urllib.parse.urlencode({"s": PRODUCT})
STOREFRONT_OTHER = "/search?" + urllib.parse.urlencode({"s": "Qualification", "label": PRODUCT})


def sha(data):
    return hashlib.sha256(data).hexdigest()


def free_ports():
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(2)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def get_response(endpoint, host, target, method="GET", extra_headers=None):
    url = urllib.parse.urlsplit(endpoint)
    conn = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=10)
    try:
        conn.request(method, target, headers={
            "Host": host, "User-Agent": "Jiro business policy qualification", **(extra_headers or {}),
        })
        response = conn.getresponse()
        body = response.read((2 << 20) + 1)
        assert len(body) <= 2 << 20
        return response.status, body
    finally:
        conn.close()


def wait_until(operation):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if operation():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.3)
    raise RuntimeError("requested readiness check exceeded 30 seconds")


def new_policy(erp_upstream, shop_upstream, erp_host, shop_host):
    def app(name, host, upstream, rule=""):
        return {
            "application_id": name, "name": name, "hosts": [host.split(":")[0]], "upstream": upstream,
            "policy": {
                "mode": "enforcing", "paranoia": 1, "inbound_threshold": 5, "outbound_threshold": 4,
                "request_limit": 1048576, "response_limit": 1048576, "inspect_response": False,
                "exclusions": [], "scoped_exceptions": [], "custom_rules": rule,
            },
        }
    # A deliberate false refusal for a harmless, seeded storefront search.
    rule = f'SecRule ARGS_GET:s "@streq {PRODUCT}" "id:{RULE},phase:2,deny,status:403,log,msg:\'Fixture search refusal\'"'
    return {"schema_version": 2, "revision": 1, "applications": [
        app("dolibarr", erp_host, erp_upstream),
        app("prestashop", shop_host, shop_upstream, rule),
    ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--erp-upstream", required=True)
    parser.add_argument("--shop-upstream", required=True)
    parser.add_argument("--erp-host", required=True)
    parser.add_argument("--shop-host", required=True)
    parser.add_argument("--erp-fixture", type=Path, help="Owned synthetic Dolibarr fixture containing an API key")
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    package = args.package.resolve(strict=True)
    package_hash = sha(package.read_bytes())
    assert package_hash == Path(str(package) + ".sha256").read_text().split()[0]
    lab_erp_key = json.loads(args.erp_fixture.read_text())["api_key"] if args.erp_fixture else None
    roles = {"dolibarr": (args.erp_upstream, args.erp_host), "prestashop": (args.shop_upstream, args.shop_host)}
    expected_product = PRODUCT.encode()
    wait_until(lambda: (result := get_response(*roles["prestashop"], SEARCH))[0] == 200 and expected_product in result[1])
    wait_until(lambda: get_response(*roles["dolibarr"], "/index.php")[0] == 200)
    print("Both restored applications passed origin checks.", flush=True)
    cases = [
        ("storefront-search", "prestashop", "GET", SEARCH, 403, 200),
        ("same-input-other-path", "prestashop", "GET", NEIGHBOR, 403, 403),
        ("same-input-other-method", "prestashop", "POST", SEARCH, 403, 403),
        ("storefront-neighbor-search", "prestashop", "GET", STOREFRONT_OTHER, 200, 200),
        ("storefront-home", "prestashop", "GET", "/", 200, 200),
        ("erp-same-query-field", "dolibarr", "GET", ERP_SEARCH, 200, 200),
        ("erp-login-page", "dolibarr", "GET", "/index.php", 200, 200),
    ]
    evidence = {
        "scope": "owned Linux amd64 staging qualification with a deliberately seeded false refusal",
        "package_sha256": package_hash, "phases": {}, "rule_id": RULE,
    }
    with tempfile.TemporaryDirectory(prefix="jiro-business-policy-") as temp:
        root = Path(temp)
        subprocess.run(["tar", "-xzf", str(package), "-C", temp], check=True)
        subprocess.run(["sh", str(root / "install.sh")], env=dict(os.environ, DESTDIR=str(root / "installed")),
                       check=True, stdout=subprocess.DEVNULL)
        binary = root / "installed/usr/lib/openwaf"
        evidence["server_sha256"] = sha((binary / "waf-server").read_bytes())
        active_path = root / "policy.json"
        baseline, candidate, corpus = (root / filename for filename in ("baseline.json", "draft.json", "fixtures.json"))
        initial = new_policy(args.erp_upstream, args.shop_upstream, args.erp_host, args.shop_host)
        active_path.write_text(json.dumps(initial))
        admin_port, proxy_port = free_ports()
        admin_url = f"http://127.0.0.1:{admin_port}/api/v1/"
        proxy = f"http://127.0.0.1:{proxy_port}"
        token, password = secrets.token_hex(32), secrets.token_hex(24)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                              urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def api(path, payload=None, bearer=None):
            headers = {"Content-Type": "application/json"}
            if bearer:
                headers["Authorization"] = "Bearer " + bearer
            data = None if payload is None else json.dumps(payload).encode()
            request = urllib.request.Request(admin_url + path, data=data, headers=headers)
            with opener.open(request, timeout=10) as response:
                return json.load(response)

        def start(log):
            return subprocess.Popen([str(binary / "waf-server"), "-config", str(active_path),
                "-listen", f"127.0.0.1:{proxy_port}", "-admin", f"127.0.0.1:{admin_port}"],
                cwd=root, env=dict(os.environ, OPENWAF_ADMIN_TOKEN=token), stdout=log, stderr=log)

        def stop(process):
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=25)

        def login():
            api("login", {"username": "reviewer", "password": password})

        def check_phase(name, activated=False):
            rows = {}
            for ident, app, method, target, before, after in cases:
                status, body = get_response(proxy, roles[app][1], target, method)
                want = after if activated else before
                assert status == want, f"{name}/{ident}: {status}, expected {want}"
                if ident == "storefront-search" and activated:
                    assert expected_product in body, "storefront did not return the seeded product"
                if ident == "erp-login-page":
                    assert b"username" in body and b"dolibarr" in body.lower(), "ERP login form was absent"
                rows[ident] = status
            if lab_erp_key:
                status, body = get_response(proxy, args.erp_host, "/api/index.php/thirdparties?limit=1",
                                            extra_headers={"DOLAPIKEY": lab_erp_key})
                assert status == 200 and len(json.loads(body)) == 1, "ERP database-backed API read failed"
                rows["erp-authenticated-customer-list"] = status
            evidence["phases"][name] = rows
            print(name + " passed.", flush=True)

        with (root / "gateway.log").open("wb") as log:
            process = start(log)
            try:
                wait_until(lambda: api("health", bearer=token)["ready"])
                check_phase("baseline")
                active = api("config", bearer=token)
                baseline.write_text(json.dumps(active))
                events = api("events/search?action=blocked&application=prestashop", bearer=token)["items"]
                event = next(row for row in events if row["method"] == "GET" and row["path"] == "/search" and
                             any(match["id"] == RULE and match["phase"] == 2 and "ARGS_GET:s" in match["targets"]
                                 for match in row["matches"]))
                assert event["policy_revision"] == active["revision"]
                draft = json.loads(json.dumps(active))
                draft["applications"][1]["policy"]["scoped_exceptions"] = [{
                    "id": "reviewed-search", "method": event["method"], "path": event["path"], "collection": "ARGS_GET",
                    "parameter": "s", "rule_ids": [RULE], "owner": "Storefront lab", "reason": f"Review of event {event['id']}",
                }]
                candidate.write_text(json.dumps(draft))
                corpus.write_text(json.dumps({"version": 1, "fixtures": [
                    {"id": ident, "host": roles[app][1], "method": method, "target": target,
                     "headers": {"User-Agent": ["Jiro business policy qualification"]},
                     "expected": "blocked" if after == 403 else "allowed", "response": {"status": 200}}
                    for ident, app, method, target, _, after in cases
                ]}))
                start_replay = time.monotonic()
                report = subprocess.check_output([str(binary / "waf-admin"), "policy-replay",
                    "-baseline", str(baseline), "-candidate", str(candidate), "-corpus", str(corpus)], cwd=root)
                replay = json.loads(report)["result"]
                evidence["replay_elapsed_ms"] = round((time.monotonic() - start_replay) * 1000)
                assert replay["changed_fixtures"] == 1 and replay["baseline_accuracy"]["false_refusals"] == 1
                assert replay["candidate_accuracy"]["correct"] == len(cases)
                binding = {key: replay[key] for key in ("baseline_policy", "candidate_policy", "engine",
                    "crs_version", "crs_sha256", "corpus_sha256")}
                evidence.update(binding=binding, replay_report_sha256=sha(report), replay_fixtures=len(cases),
                                changed_fixtures=replay["changed_fixtures"], baseline_accuracy=replay["baseline_accuracy"],
                                candidate_accuracy=replay["candidate_accuracy"])
                api("accounts", {"revision": 1, "username": "reviewer", "role": "administrator",
                    "password": password, "reason": "Owned lab review fixture"}, bearer=token)
                login()
                api("config/review", {"config": draft, "binding": binding})
                staged = api("config/stage", {"config": draft, "binding": binding, "approved": True,
                    "report_sha256": sha(report), "approval_reason": "Review the seeded storefront false refusal"})
                assert staged["ready"]
                assert api("config", bearer=token) == active
                check_phase("staged")
                stop(process)
                process = start(log)
                wait_until(lambda: api("health", bearer=token)["ready"])
                login()
                stage = api("config/stage")
                assert stage["ready"] and stage["stage"]["id"] == staged["stage"]["id"]
                check_phase("after-restart")
                committed = api("config/stage/activate", {"stage_id": stage["stage"]["id"], "activate": True,
                    "reason": "Activate the reviewed storefront exception"})
                assert committed["revision"] == 2 and committed["applications"][0] == active["applications"][0]
                assert committed["applications"][1]["policy"]["scoped_exceptions"] == draft["applications"][1]["policy"]["scoped_exceptions"]
                check_phase("activated", activated=True)
                reverted = api("config/rollback", {"revision": 2, "target_revision": 1,
                    "reason": "Restore the original business policy"})
                assert reverted["revision"] == 3 and reverted["applications"] == active["applications"]
                check_phase("rolled-back")
                journal = api("audit?limit=100", bearer=token)["items"]
                operations = {row["operation"] for row in journal if row["outcome"] == "success"}
                assert {"policy.stage.approved", "policy.stage.activate.request", "policy.rollback.request"} <= operations
                evidence.update(passed=True, revisions=[1, 2, 3], stage_survived_restart=True,
                                approval_activation_rollback_audited=True, erp_policy_unchanged=True)
                args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
            finally:
                stop(process)


if __name__ == "__main__":
    main()
