"""Qualify MFA, scoped authorization and credential recovery on an extracted preview."""

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def otp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.digest(key, struct.pack(">Q", step), "sha1")
    offset = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset:offset+4], 'big') & 0x7fffffff) % 1000000:06d}"


def fresh_window():
    seconds = time.time() % 30
    if seconds > 25:
        time.sleep(30.25 - seconds)
    return int(time.time() // 30)


class Session:
    def __init__(self, secret=""):
        self.secret = secret
        self.client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def api(self, path, expected=200, body=None):
        headers = {"Authorization": "Bearer " + self.secret} if self.secret else {}
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request("http://127.0.0.1:18081/api/v1/" + path, data=data, headers=headers)
        try:
            with self.client.open(request, timeout=6) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        require(status == expected, f"{path}: HTTP {status}, expected {expected}")
        return json.loads(raw)


def application_request(host, path, expected):
    req = urllib.request.Request("http://127.0.0.1:18080" + path, headers={"Host": host, "User-Agent": "Jiro identity qualification"})
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with client.open(req, timeout=5) as reply:
            status, body = reply.status, reply.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    require(status == expected, f"{host}{path}: HTTP {status}, expected {expected}")
    return body


def main(bundle):
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=bundle, check=True)
    subprocess.run(["docker", "load", "-i", str(bundle / "jiro-image.tar.gz")], check=True)
    image = (bundle / ".env").read_text().strip().removeprefix("JIRO_IMAGE=")
    image_id = (bundle / "image-id.txt").read_text().strip()
    actual = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", image], text=True).strip()
    require(actual == image_id, "loaded image does not match the bundle")

    project = "jiro-identity-" + secrets.token_hex(6)
    restored = project + "-recovered"
    state = "/var/lib/jiro"
    recover = state + "/identity-restored"
    env = dict(os.environ)
    env.pop("JIRO_IMAGE", None)
    compose = ["docker", "compose", "-p", project, "--env-file", str(bundle / ".env"), "-f", str(bundle / "compose.yaml")]
    fixture_password = secrets.token_urlsafe(33)

    def docker(*args, capture=False):
        process = subprocess.run([*compose, *args], env=env, capture_output=capture, check=True, text=True, timeout=110)
        return process.stdout.strip() if capture else None

    def login(name, code="", expected=200):
        session = Session()
        session.api("login", expected, {"username": name, "password": fixture_password, "code": code})
        return session

    def enroll(session, name):
        key = session.api("me/mfa/setup", body={"password": fixture_password})["secret"]
        step = fresh_window()
        session.api("me/mfa/enable", body={"password": fixture_password, "code": otp(key, step - 1)})
        return key, login(name, otp(key, step)), step

    try:
        docker("up", "--no-build", "--wait", "--wait-timeout", "90")
        bootstrap = docker("exec", "-T", "jiro", "cat", state + "/admin-token", capture=True)
        root = Session(bootstrap)
        base = root.api("config")
        policy = {k: v for k, v in base.items() if k not in {"schema_version", "revision", "name", "upstream", "application_id"}}
        hosts = {"shop": "shop.example.test", "erp": "erp.example.test"}
        root.api("config/apply", body={"reason": "Install isolated routing fixtures", "config": {
            "revision": base["revision"], "schema_version": 2, "applications": [
                {"application_id": name, "name": name, "upstream": base["upstream"], "hosts": [host], "policy": policy}
                for name, host in hosts.items()
            ],
        }})

        for name, role in (("fixture-admin", "administrator"), ("fixture-pending", "administrator"), ("fixture-operator", "operator")):
            account = {"revision": root.api("accounts")["revision"], "role": role, "username": name,
                       "password": fixture_password, "reason": "Create isolated identity fixture"}
            if role == "operator":
                account["access"] = {"application_ids": ["shop"]}
            root.api("accounts", body=account)

        weak = login("fixture-pending")
        weak.api("config")
        old_key, named, step = enroll(login("fixture-admin"), "fixture-admin")
        named.api("security-policy", body={"revision": root.api("accounts")["revision"], "require_admin_mfa": True,
                                          "password": fixture_password, "code": otp(old_key, step + 1), "reason": "Require named MFA"})
        weak.api("config", 403)
        login("fixture-pending").api("config", 403)
        login("fixture-admin", expected=401)
        login("fixture-admin", otp(old_key, step + 1), expected=401)
        named.api("config")
        print("PASS: named administrator MFA, OTP replay refusal and enrollment-only restrictions", flush=True)

        for host in hosts.values():
            application_request(host, "/blocked.html", 403)
        operator = login("fixture-operator")
        scoped = operator.api("config")
        require([a["application_id"] for a in scoped["applications"]] == ["shop"], "operator received unassigned application")
        operator.api("events/search?application=erp", 403)
        operator.api("config/history", 403)
        require(len(operator.api("events/search?application=shop")["items"]) == 1, "scoped operator did not find assigned event")
        operator.api("applications", 403, {})
        scoped["applications"][0]["name"] = "Scoped qualification change"
        operator.api("config/apply", body={"config": scoped, "reason": "Update assigned app"})
        require([a["name"] for a in root.api("config")["applications"]] == ["Scoped qualification change", "erp"],
                "scoped edit changed the other app")

        def issue(owner, scopes):
            return root.api("tokens", 201, {"revision": root.api("tokens")["revision"], "owner": owner,
                                           "name": owner + " token", "scopes": scopes, "lifetime_hours": 1, "reason": "Qualify token handling"})

        service_token = issue("fixture-operator", ["policy:read", "events:read"])
        automation = Session(service_token["secret"])
        automation.api("events/search?application=shop")
        automation.api("events/search?application=erp", 403)
        automation.api("health", 403)
        root.api("tokens/" + service_token["token"]["id"] + "/revoke",
                 body={"revision": root.api("tokens")["revision"], "reason": "Retire test integration"})
        automation.api("config", 401)
        print("PASS: application-scoped account and token access, assigned edit and token revocation", flush=True)

        old_admin_token = Session(issue("fixture-admin", ["monitoring:read"])["secret"])
        old_admin_token.api("health")
        reset = {"revision": root.api("accounts")["revision"], "username": "fixture-admin", "reason": "Recover lost fixture authenticator"}
        named.api("accounts/mfa-reset", 403, reset)
        root.api("accounts/mfa-reset", body=reset)
        named.api("config", 401)
        old_admin_token.api("health", 401)
        require(root.api("security-policy")["require_admin_mfa"], "recovery disabled enforcement")
        limited = login("fixture-admin")
        limited.api("config", 403)
        new_key, recovered, recovery_step = enroll(limited, "fixture-admin")
        require(new_key != old_key, "replacement enrollment reused the old factor")
        recovered.api("config")
        login("fixture-admin", otp(old_key, recovery_step + 1), expected=401)

        docker("stop", "jiro")
        maintenance = ("run", "--no-deps", "--rm", "--pull", "never", "-T", "--entrypoint", "waf-admin", "jiro")
        checkpoint = state + "/identity-checkpoint"
        docker(*maintenance, "backup", "-config", state + "/policy.json", "-binary", "/usr/local/bin/waf-server",
               "-admin-token-file", state + "/admin-token", "-out", checkpoint, capture=True)
        docker(*maintenance, "verify", "-backup", checkpoint, capture=True)
        docker(*maintenance, "restore", "-backup", checkpoint, "-out", recover, capture=True)
        docker("run", "-d", "--rm", "--no-deps", "--pull", "never", "-T", "--name", restored, "--entrypoint", "waf-server", "jiro",
               "-config=" + recover + "/state/policy.json", "-event-db=" + recover + "/state/events.db",
               "-admin-token-file=" + recover + "/private/admin-token.txt", "-admin=127.0.0.1:18081", "-listen=127.0.0.1:18080")
        booted = subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}", restored], text=True).strip()
        require(booted == image_id, "restore booted the wrong image")
        for _ in range(50):
            try:
                root.api("health")
                break
            except urllib.error.URLError:
                time.sleep(0.2)
        require(root.api("security-policy")["require_admin_mfa"], "restored admin policy lost MFA")
        step = max(fresh_window(), recovery_step + 1)
        login("fixture-admin", otp(new_key, step)).api("config")
        login("fixture-operator").api("events/search?application=erp", 403)
        automation.api("config", 401)
        old_admin_token.api("health", 401)
        operations = {(e["operation"], e["outcome"]) for e in root.api("audit")["items"]}
        require(("account.mfa.recover", "success") in operations and ("automation.revoke", "success") in operations,
                "recovery or revocation audit outcome missing after restore")
        application_request(hosts["shop"], "/", 200)
        print("PASS: bootstrap factor recovery, replacement sign-in, preserved revocations and audit on exact-image restore", flush=True)
    finally:
        existing = subprocess.run(["docker", "inspect", restored], capture_output=True)
        if existing.returncode == 0:
            subprocess.run(["docker", "stop", "--time", "10", restored], check=True, stdout=subprocess.DEVNULL)
        docker("down", "--volumes")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
