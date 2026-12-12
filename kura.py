#!/usr/bin/env python3
"""Kura — a small local-first password manager (v0).

Two jobs in one encrypted vault:
  1. classic password entries (site / username / password / notes / TOTP)
  2. a WebAuthn software authenticator: it creates passkeys (ES256 and
     ML-DSA-44) and signs assertions, keeping the private keys inside the
     same encrypted vault. The ML-DSA support is the point — as of late
     2026 almost no shipping authenticator creates ML-DSA passkeys, and
     platform authenticators on iOS cannot create them at all.

Vault format: a JSON envelope {kdf, nonce, ciphertext}. The vault key is
scrypt(master_password, salt) and the payload is AES-256-GCM. Nothing
secret is ever written outside the encrypted payload.

Commands (KURA_VAULT selects the vault file, KURA_PASSWORD the master password):
  init                          create a vault
  add <title> <user> <pass> [url]
  list                          entries and passkeys
  get <query>                   show matching entries in plaintext
  gen [length]                  print a random password (default 20)
  audit                         flag weak passwords (<12 chars or one char class)
  rotate <query> [length]       replace the password of the single match (default 20);
                                the old one is kept in previous_passwords
  delete <query>                delete the single match

Deps: cryptography, cbor2, dilithium-py.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import sys
import time
import uuid

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from dilithium_py.ml_dsa import ML_DSA_44

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1
ALG_ES256, ALG_MLDSA44 = -7, -48


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------

class Vault:
    def __init__(self, path: str, password: str, data: dict | None = None):
        self.path = path
        self.password = password
        self.data = data if data is not None else {"entries": [], "passkeys": []}

    # -- persistence ---------------------------------------------------------
    @classmethod
    def create(cls, path: str, password: str) -> "Vault":
        v = cls(path, password)
        v.save()
        return v

    @classmethod
    def open(cls, path: str, password: str) -> "Vault":
        env = json.loads(open(path, encoding="utf-8").read())
        salt = b64d(env["kdf"]["salt"])
        key = _derive(password, salt)
        plain = AESGCM(key).decrypt(b64d(env["nonce"]), b64d(env["ciphertext"]), None)
        return cls(path, password, json.loads(plain.decode()))

    def save(self) -> None:
        salt = os.urandom(16)
        key = _derive(self.password, salt)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, json.dumps(self.data).encode(), None)
        env = {
            "version": 1,
            "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
                    "salt": b64u(salt)},
            "nonce": b64u(nonce),
            "ciphertext": b64u(ct),
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(env, f)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    # -- password entries ------------------------------------------------------
    def add_entry(self, title: str, username: str, password: str,
                  url: str = "", notes: str = "", totp: str = "") -> dict:
        e = {"id": uuid.uuid4().hex, "title": title, "username": username,
             "password": password, "url": url, "notes": notes, "totp": totp,
             "created_at": int(time.time())}
        self.data["entries"].append(e)
        self.save()
        return e

    def find_entries(self, query: str) -> list[dict]:
        q = query.lower()
        return [e for e in self.data["entries"]
                if q in e["title"].lower() or q in e["username"].lower()
                or q in e.get("url", "").lower()]

    def rotate_password(self, entry_id: str, length: int = 20) -> str:
        """Replace an entry's password with a fresh random one. The old
        password is kept in entry["previous_passwords"] (optional key, so
        vaults written before this existed still open and read normally)."""
        e = self._entry_by_id(entry_id)
        new = generate_password(length)
        e.setdefault("previous_passwords", []).append(
            {"password": e["password"], "rotated_at": int(time.time())})
        e["password"] = new
        self.save()
        return new

    def delete_entry(self, entry_id: str) -> dict:
        e = self._entry_by_id(entry_id)
        self.data["entries"] = [x for x in self.data["entries"] if x["id"] != entry_id]
        self.save()
        return e

    def _entry_by_id(self, entry_id: str) -> dict:
        for e in self.data["entries"]:
            if e["id"] == entry_id:
                return e
        raise KeyError(entry_id)

    # -- passkeys (software authenticator) -------------------------------------
    def create_passkey(self, options: dict, origin: str) -> dict:
        """WebAuthn registration: build an attestation response and store
        the new private key in the vault. Returns the credential JSON in
        the shape a browser would POST to the RP's register/finish."""
        challenge = b64d(options["challenge"])
        rp_id = options["rp"]["id"]
        user_handle = b64d(options["user"]["id"])
        algs = [p["alg"] for p in options.get("pubKeyCredParams", [])]
        credential_id = os.urandom(32)
        if ALG_MLDSA44 in algs:
            public_key, secret_key = ML_DSA_44.keygen()
            cose = {1: 7, 3: ALG_MLDSA44, -4: public_key}  # AKP key per RFC 9964
            alg, priv_b64 = ALG_MLDSA44, b64u(secret_key)
        elif ALG_ES256 in algs:
            key = ec.generate_private_key(ec.SECP256R1())
            pub = key.public_key().public_numbers()
            cose = {1: 2, 3: ALG_ES256, -1: 1,
                    -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")}
            alg = ALG_ES256
            priv_b64 = b64u(key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            public_key = None
        else:
            raise ValueError(f"no supported algorithm offered: {algs}")
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([0x41 | 0x04])  # UP | UV | AT
            + struct.pack(">I", 0)
            + b"\x00" * 16
            + struct.pack(">H", len(credential_id))
            + credential_id
            + cbor2.dumps(cose)
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        record = {
            "credential_id": b64u(credential_id),
            "rp_id": rp_id,
            "user_handle": b64u(user_handle),
            "user_name": options["user"].get("name", ""),
            "alg": alg,
            "private_key": priv_b64,
            "public_key": b64u(public_key) if alg == ALG_MLDSA44 else "",
            "sign_count": 0,
            "created_at": int(time.time()),
        }
        self.data["passkeys"].append(record)
        self.save()
        return {
            "id": record["credential_id"], "rawId": record["credential_id"],
            "response": {
                "clientDataJSON": b64u(_client_data("webauthn.create", challenge, origin)),
                "attestationObject": b64u(attestation),
                "transports": ["internal"],
            },
            "type": "public-key", "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }

    def sign_assertion(self, options: dict, origin: str,
                       credential_id: str | None = None) -> dict:
        """WebAuthn authentication: sign a challenge with a stored passkey.
        With credential_id=None the single passkey for the RP is used (or,
        for a discoverable request, the first one stored for that RP)."""
        challenge = b64d(options["challenge"])
        rp_id = options["rpId"]
        candidates = [p for p in self.data["passkeys"] if p["rp_id"] == rp_id]
        if credential_id:
            candidates = [p for p in candidates if p["credential_id"] == credential_id]
        if not candidates:
            raise ValueError(f"no passkey stored for rp {rp_id}")
        record = candidates[0]
        record["sign_count"] += 1
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([0x01 | 0x04])  # UP | UV
            + struct.pack(">I", record["sign_count"])
        )
        client = _client_data("webauthn.get", challenge, origin)
        signed = auth_data + hashlib.sha256(client).digest()
        if record["alg"] == ALG_MLDSA44:
            signature = ML_DSA_44.sign(b64d(record["private_key"]), signed)
        else:
            key = serialization.load_der_private_key(b64d(record["private_key"]), None)
            signature = key.sign(signed, ec.ECDSA(hashes.SHA256()))
        self.save()
        return {
            "id": record["credential_id"], "rawId": record["credential_id"],
            "response": {
                "clientDataJSON": b64u(client),
                "authenticatorData": b64u(auth_data),
                "signature": b64u(signature),
                "userHandle": record["user_handle"],
            },
            "type": "public-key", "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }


def _derive(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        password.encode())


def _client_data(typ: str, challenge: bytes, origin: str) -> bytes:
    return json.dumps({"type": typ, "challenge": b64u(challenge), "origin": origin,
                       "crossOrigin": False}, separators=(",", ":")).encode()


def generate_password(length: int = 20) -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


WEAK_MIN_LENGTH = 12


def password_weakness(pw: str) -> list[str]:
    """Reasons a password is weak; empty list means it passes the audit."""
    reasons = []
    if len(pw) < WEAK_MIN_LENGTH:
        reasons.append(f"{WEAK_MIN_LENGTH}文字未満")
    classes = {
        "小文字": any(c.islower() for c in pw),
        "大文字": any(c.isupper() for c in pw),
        "数字": any(c.isdigit() for c in pw),
        "記号": any(not c.isalnum() for c in pw),
    }
    if sum(classes.values()) == 1:
        reasons.append("1種類の文字のみ（" + next(k for k, v in classes.items() if v) + "）")
    return reasons


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _pw() -> str:
    pw = os.environ.get("KURA_PASSWORD")
    if pw:
        return pw
    import getpass
    return getpass.getpass("master password: ")


def _audit(vault: Vault) -> int:
    """List every entry, flag weak passwords and duplicate titles. Never
    prints passwords; always exits 0 (it is a report, not a check)."""
    entries = vault.data["entries"]
    now = int(time.time())
    title_counts: dict[str, int] = {}
    for e in entries:
        k = e["title"].casefold()
        title_counts[k] = title_counts.get(k, 0) + 1
    weak = 0
    for e in entries:
        reasons = password_weakness(e["password"])
        weak += bool(reasons)
        age = (now - e.get("created_at", now)) // 86400
        line = (f"[{'WEAK' if reasons else 'ok  '}] {e['title']}  {e['username']}"
                f"  len={len(e['password'])}  age={age}日")
        if reasons:
            line += "  理由: " + "、".join(reasons)
        if title_counts[e["title"].casefold()] > 1:
            line += "  [重複タイトル]"
        print(line)
    print(f"{len(entries)} entries, {weak} weak")
    return 0


def _single_match(vault: Vault, query: str) -> dict | None:
    """The one entry matching query, or None (after printing why) if the
    query matches zero or several entries."""
    matches = vault.find_entries(query)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        print(f"error: no entry matches {query!r}; nothing changed", file=sys.stderr)
    else:
        print(f"error: {query!r} matches {len(matches)} entries; nothing changed:",
              file=sys.stderr)
        for e in matches:
            print(f"  - {e['title']}  {e['username']}", file=sys.stderr)
    return None


def _rotate(vault: Vault, args: list[str]) -> int:
    if not args:
        print("usage: kura rotate <query> [length]", file=sys.stderr)
        return 2
    length = 20
    if len(args) > 1:
        try:
            length = int(args[1])
        except ValueError:
            length = 0
        if length < 1:
            print(f"error: length must be a positive integer, got {args[1]!r}",
                  file=sys.stderr)
            return 2
    e = _single_match(vault, args[0])
    if e is None:
        return 1
    new = vault.rotate_password(e["id"], length)
    print(f"rotated: {e['title']} ({e['username']})")
    print(f"  pass: {new}")
    return 0


def _delete(vault: Vault, args: list[str]) -> int:
    if not args:
        print("usage: kura delete <query>", file=sys.stderr)
        return 2
    e = _single_match(vault, args[0])
    if e is None:
        return 1
    vault.delete_entry(e["id"])
    print(f"deleted: {e['title']} ({e['username']})")
    return 0


def main(argv: list[str]) -> int:
    path = os.environ.get("KURA_VAULT", os.path.expanduser("~/.kura/vault.json"))
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "init":
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Vault.create(path, _pw())
        print(f"vault created: {path}")
        return 0
    vault = Vault.open(path, _pw())
    if cmd == "add":
        e = vault.add_entry(argv[2], argv[3], argv[4],
                            url=argv[5] if len(argv) > 5 else "")
        print(f"added: {e['title']} ({e['username']})")
    elif cmd == "list":
        for e in vault.data["entries"]:
            print(f"- {e['title']}  {e['username']}  {e.get('url', '')}")
        for p in vault.data["passkeys"]:
            alg = "ML-DSA-44" if p["alg"] == ALG_MLDSA44 else "ES256"
            print(f"- [passkey] {p['rp_id']}  {p['user_name']}  ({alg})")
    elif cmd == "get":
        for e in vault.find_entries(argv[2]):
            print(f"{e['title']}\n  user: {e['username']}\n  pass: {e['password']}")
    elif cmd == "gen":
        print(generate_password(int(argv[2]) if len(argv) > 2 else 20))
    elif cmd == "audit":
        return _audit(vault)
    elif cmd == "rotate":
        return _rotate(vault, argv[2:])
    elif cmd == "delete":
        return _delete(vault, argv[2:])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
