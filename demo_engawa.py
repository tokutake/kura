"""Kura end-to-end demo against the production Engawa service.

Creates a throwaway Engawa user whose passkey is an ML-DSA-44 key
generated and held by Kura, registers it, logs in with it, then disables
the throwaway user. Run with the Engawa venv python (deps live there).
"""
import json
import os
import sys
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kura import Vault, generate_password  # noqa: E402

BASE = "https://engawa-1356941076.asia-northeast1.run.app"
NAME = "kura-probe-1204"
SECRETS = json.load(open(os.path.expanduser("~/.config/engawa/secrets.json")))


def call(path, payload=None, token=None, method="POST"):
    headers = {"Content-Type": "application/json", "X-Engawa": "1"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            body = r.read()
            return r.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read()
        try:
            return e.code, json.loads(body) if body else {}
        except Exception:
            return e.code, {}


def opts(body):
    o = body["options"]
    return o if isinstance(o, dict) else json.loads(o)


def main():
    vault_path = "/tmp/kura-demo-vault.json"
    if os.path.exists(vault_path):
        os.remove(vault_path)
    vault = Vault.create(vault_path, "demo-master-password")

    # 1) classic password entry round-trip
    vault.add_entry("Example Bank", "hokuto", generate_password(),
                    url="https://example-bank.invalid")
    reopened = Vault.open(vault_path, "demo-master-password")
    assert len(reopened.find_entries("bank")) == 1
    print("PASS vault: entry stored and reopened")

    # 2) register an ML-DSA passkey on the real Engawa
    status, begin = call("/api/v1/passkey/register/begin", {"name": NAME})
    assert status == 200, (status, begin)
    o = opts(begin)
    offered = [p["alg"] for p in o["pubKeyCredParams"]]
    print(f"     Engawa offered algs: {offered}")
    credential = vault.create_passkey(o, BASE)
    status, _ = call("/api/v1/passkey/register/finish",
                     {"ceremony": begin["ceremony"], "credential": credential})
    print(f"     register/finish -> {status}")
    assert status == 201, status
    stored = vault.data["passkeys"][0]
    assert stored["alg"] == -48, stored["alg"]
    print("PASS register: ML-DSA-44 passkey created by Kura and accepted by Engawa")

    # 3) log in with it (named flow; production has no discoverable yet)
    status, begin = call("/api/v1/passkey/login/begin", {"name": NAME})
    assert status == 200, (status, begin)
    assertion = vault.sign_assertion(opts(begin), BASE)
    status, body = call("/api/v1/passkey/login/finish",
                        {"ceremony": begin["ceremony"], "credential": assertion})
    print(f"     login/finish -> {status} {body}")
    assert status == 200, status
    print("PASS login: ML-DSA assertion verified by Engawa")

    # 4) clean up: disable the throwaway user
    status, _ = call(f"/api/v1/admin/users/{NAME}/disable", {},
                     token=SECRETS["admin_token"])
    print(f"     cleanup disable -> {status}")
    print("RESULT: ALL PASS")


if __name__ == "__main__":
    main()
