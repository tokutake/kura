# Kura

A small local-first password manager. Single file (`kura.py`), no server.

- **Encrypted vault**: scrypt + AES-256-GCM. The vault file (`~/.kura/vault.json`) holds password entries and passkey private keys. Nothing secret is ever written outside the encrypted payload — never commit the vault file, and never store the master password anywhere.
- **Password entries**: site / username / password / URL / notes / TOTP.
- **WebAuthn software authenticator**: creates passkeys (ES256 and ML-DSA-44) and signs assertions, keeping the private keys inside the same vault. ML-DSA is the point — as of late 2026 almost no shipping authenticator creates ML-DSA passkeys.

## Commands

```
kura init                          # create a vault
kura add <title> <user> <pass> [url]
kura list                          # entries + passkeys (no passwords shown)
kura get <query>                   # show an entry
kura gen [length]                  # generate a strong password (default 20)
kura audit                         # list entries, flagging weak passwords
kura rotate <query> [length]       # replace an entry's password (old one kept in previous_passwords)
kura delete <query>                # delete an entry
```

`rotate` and `delete` only act when the query matches exactly one entry.

## Development

- Development: Claude Code. Operations and verification: Muse. Direction and approvals: Hokuto.
- Briefs: `CLAUDE_BRIEF<n>.md`. Each task's summary: `SUMMARY<n>.md`.
- Tests: `test_kura.py` (stdlib `unittest` only, throwaway vaults). Run with a Python that has `cryptography`, `cbor2`, `dilithium-py`.
