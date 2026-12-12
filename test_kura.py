"""Tests for kura.py. Every run uses a throwaway vault in a temp directory and
a throwaway master password (generated per run). The real ~/.kura/vault.json
is never touched: KURA_VAULT is always set for every subprocess.

Run:  python -m unittest -v test_kura
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kura  # noqa: E402

KURA = os.path.join(HERE, "kura.py")


class KuraCLITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kura-test-")
        self.vault = os.path.join(self.tmp, "vault.json")
        self.pw = "throwaway-" + kura.generate_password(16)
        self.env = dict(os.environ, KURA_VAULT=self.vault, KURA_PASSWORD=self.pw)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers ---------------------------------------------------------------
    def run_kura(self, *args):
        p = subprocess.run([sys.executable, KURA, *args], env=self.env,
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def open_vault(self):
        return kura.Vault.open(self.vault, self.pw)

    def entry(self, vault, title):
        matches = [e for e in vault.data["entries"] if e["title"] == title]
        self.assertEqual(len(matches), 1, f"expected one entry titled {title!r}")
        return matches[0]

    # the flow ----------------------------------------------------------------
    def test_full_flow(self):
        # init
        rc, out, err = self.run_kura("init")
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(self.vault))
        self.assertEqual(os.stat(self.vault).st_mode & 0o777, 0o600)
        with open(self.vault, encoding="utf-8") as f:
            env = json.load(f)
        self.assertEqual(env["version"], 1)
        self.assertEqual(env["kdf"]["name"], "scrypt")
        self.assertEqual((env["kdf"]["n"], env["kdf"]["r"], env["kdf"]["p"]),
                         (kura.SCRYPT_N, kura.SCRYPT_R, kura.SCRYPT_P))

        # add: two weak, one strong, two sharing a title
        weak_digits = "123456"                    # 6 chars, digits only
        weak_lower = "abcdefghijk"                # 11 chars, lowercase only
        strong = kura.generate_password(20)
        dup_pw_1 = kura.generate_password(20)
        dup_pw_2 = kura.generate_password(20)
        for args in [("add", "Alpha Digits", "alphauser", weak_digits),
                     ("add", "Beta Lower", "betauser", weak_lower),
                     ("add", "Gamma Strong", "gammauser", strong),
                     ("add", "Dup Site", "dupuser1", dup_pw_1),
                     ("add", "Dup Site", "dupuser2", dup_pw_2)]:
            rc, out, err = self.run_kura(*args)
            self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.open_vault().data["entries"]), 5)

        # audit: weak ones flagged, duplicate title annotated, exit 0, no passwords
        rc, out, err = self.run_kura("audit")
        self.assertEqual(rc, 0, err)
        print("\n--- audit (before rotate) ---\n" + out, file=sys.stderr)
        lines = out.splitlines()
        alpha = next(l for l in lines if "Alpha Digits" in l)
        beta = next(l for l in lines if "Beta Lower" in l)
        gamma = next(l for l in lines if "Gamma Strong" in l)
        self.assertIn("[WEAK]", alpha)
        self.assertIn("12文字未満", alpha)
        self.assertIn("1種類の文字のみ（数字）", alpha)
        self.assertIn("len=6", alpha)
        self.assertIn("[WEAK]", beta)
        self.assertIn("12文字未満", beta)
        self.assertIn("1種類の文字のみ（小文字）", beta)
        self.assertNotIn("[WEAK]", gamma)
        self.assertIn("[ok  ]", gamma)
        dups = [l for l in lines if "Dup Site" in l]
        self.assertEqual(len(dups), 2)
        for l in dups:
            self.assertIn("[重複タイトル]", l)
            self.assertNotIn("[WEAK]", l)
        self.assertIn("age=0日", alpha)
        self.assertIn("5 entries, 2 weak", lines[-1])
        for secret in (weak_digits, weak_lower, strong, dup_pw_1, dup_pw_2):
            self.assertNotIn(secret, out)

        # rotate with a unique match, default length 20
        old_alpha = self.open_vault().data["entries"][0]["password"]
        self.assertEqual(old_alpha, weak_digits)
        rc, out, err = self.run_kura("rotate", "Alpha")
        self.assertEqual(rc, 0, err)
        new_alpha = next(l for l in out.splitlines() if l.strip().startswith("pass:"))
        new_alpha = new_alpha.split("pass:", 1)[1].strip()
        self.assertEqual(len(new_alpha), 20)
        self.assertNotEqual(new_alpha, old_alpha)
        self.assertIn("rotated: Alpha Digits (alphauser)", out)

        # vault still opens after rotate; new value stored; old kept in history
        v = self.open_vault()
        e = self.entry(v, "Alpha Digits")
        self.assertEqual(e["password"], new_alpha)
        self.assertEqual(len(e["previous_passwords"]), 1)
        self.assertEqual(e["previous_passwords"][0]["password"], old_alpha)
        self.assertIsInstance(e["previous_passwords"][0]["rotated_at"], int)
        self.assertLessEqual(abs(e["previous_passwords"][0]["rotated_at"] - int(time.time())), 60)
        # a second rotate with explicit length appends to history
        rc, out, err = self.run_kura("rotate", "Alpha", "32")
        self.assertEqual(rc, 0, err)
        newer = out.split("pass:", 1)[1].strip()
        self.assertEqual(len(newer), 32)
        e = self.entry(self.open_vault(), "Alpha Digits")
        self.assertEqual(e["password"], newer)
        self.assertEqual([p["password"] for p in e["previous_passwords"]],
                         [old_alpha, new_alpha])
        # restore to a 20-char value for the rest of the flow
        rc, out, err = self.run_kura("rotate", "Alpha", "20")
        self.assertEqual(rc, 0, err)
        final_alpha = out.split("pass:", 1)[1].strip()

        # get returns the new value, not the old one
        rc, out, err = self.run_kura("get", "Alpha")
        self.assertEqual(rc, 0, err)
        self.assertIn(f"pass: {final_alpha}", out)
        self.assertNotIn(old_alpha, out)

        # audit now: Alpha rotated to a strong value, so only Beta is weak
        rc, out, err = self.run_kura("audit")
        self.assertEqual(rc, 0, err)
        self.assertIn("5 entries, 1 weak", out)
        self.assertIn("[WEAK] Beta Lower", out)
        self.assertNotIn("[WEAK] Alpha Digits", out)

        # rotate refuses on zero matches, two matches, and bad length; nothing changes
        before = json.dumps(self.open_vault().data, sort_keys=True)
        for args, want_rc in [(("rotate", "nomatch-xyz"), 1),
                              (("rotate", "Dup"), 1),
                              (("rotate", "Beta", "0"), 2),
                              (("rotate", "Beta", "abc"), 2),
                              (("rotate",), 2)]:
            rc, out, err = self.run_kura(*args)
            self.assertEqual(rc, want_rc, (args, err))
            self.assertEqual(json.dumps(self.open_vault().data, sort_keys=True), before)
        rc, out, err = self.run_kura("rotate", "Dup")
        self.assertIn("matches 2 entries", err)
        self.assertIn("dupuser1", err)
        self.assertIn("dupuser2", err)

        # delete: refuses on ambiguous query, deletes a unique one
        rc, out, err = self.run_kura("delete", "Dup")
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.open_vault().data["entries"]), 5)
        rc, out, err = self.run_kura("delete", "Gamma")
        self.assertEqual(rc, 0, err)
        self.assertIn("deleted: Gamma Strong (gammauser)", out)
        titles = [e["title"] for e in self.open_vault().data["entries"]]
        self.assertNotIn("Gamma Strong", titles)
        self.assertEqual(len(titles), 4)
        rc, out, err = self.run_kura("delete", "dupuser1")
        self.assertEqual(rc, 0, err)
        remaining = self.open_vault().data["entries"]
        self.assertEqual(len(remaining), 3)
        self.assertEqual([e["username"] for e in remaining if e["title"] == "Dup Site"],
                         ["dupuser2"])
        # get on the deleted entry finds nothing
        rc, out, err = self.run_kura("get", "Gamma")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "")

        # gen still works
        rc, out, err = self.run_kura("gen", "12")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(out.strip()), 12)

        # list still works and shows what remains
        rc, out, err = self.run_kura("list")
        self.assertEqual(rc, 0, err)
        self.assertIn("Alpha Digits", out)
        self.assertNotIn("Gamma Strong", out)

    def test_old_vault_without_history_key_still_works(self):
        """A vault written before previous_passwords existed must still be
        auditable and rotatable (the key is optional)."""
        v = kura.Vault.create(self.vault, self.pw)
        v.data["entries"].append({"id": "a" * 32, "title": "Legacy", "username": "lu",
                                  "password": "legacy123", "url": "", "notes": "",
                                  "totp": "", "created_at": int(time.time()) - 3 * 86400})
        v.save()
        rc, out, err = self.run_kura("audit")
        self.assertEqual(rc, 0, err)
        self.assertIn("[WEAK] Legacy", out)
        self.assertIn("age=3日", out)
        rc, out, err = self.run_kura("rotate", "Legacy")
        self.assertEqual(rc, 0, err)
        e =self.entry(self.open_vault(), "Legacy")
        self.assertEqual(e["previous_passwords"][0]["password"], "legacy123")

    def test_audit_classification(self):
        self.assertEqual(kura.password_weakness("abcdefghijkl"),
                         ["1種類の文字のみ（小文字）"])
        self.assertEqual(kura.password_weakness("Abcdef1!"),
                         ["12文字未満"])
        self.assertEqual(kura.password_weakness("Abcdefghij12"), [])
        self.assertEqual(kura.password_weakness("123456789012345"),
                         ["1種類の文字のみ（数字）"])
        self.assertEqual(kura.password_weakness("ABCDEFGHIJKLMN"),
                         ["1種類の文字のみ（大文字）"])
        self.assertEqual(sorted(kura.password_weakness("!!!!")),
                         sorted(["12文字未満", "1種類の文字のみ（記号）"]))

    def test_generate_password_length(self):
        for n in (1, 12, 20, 64):
            self.assertEqual(len(kura.generate_password(n)), n)


if __name__ == "__main__":
    unittest.main()
