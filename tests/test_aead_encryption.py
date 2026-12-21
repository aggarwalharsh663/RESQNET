"""Comprehensive tests for vetted PyCA AES-256-GCM callback encryption & enc1: migration."""
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resqnet.core import (
    RuleError,
    Store,
    _derive_subkey,
    _xor_keystream,
    decrypt_callback,
    derive_callback_keys,
    encrypt_callback,
    mask_phone,
)


def _make_legacy_enc1(plaintext, passphrase):
    """Test helper replicating the legacy enc1: format strictly for migration verification."""
    master = hashlib.sha256(passphrase.encode("utf-8")).digest()
    ek = _derive_subkey(master, "resqnet-cb-enc-v1")
    mk = _derive_subkey(master, "resqnet-cb-mac-v1")
    nonce = secrets.token_bytes(16)
    ct = _xor_keystream(ek, nonce, plaintext.encode("utf-8"))
    tag = hmac.new(mk, nonce + ct, hashlib.sha256).digest()
    return f"enc1:{nonce.hex()}:{ct.hex()}:{tag.hex()}"


class AeadEncryptionTests(unittest.TestCase):
    def test_roundtrip_with_random_256bit_key_and_key_separation(self):
        b64_key = "base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        enc_key, idx_key = derive_callback_keys(b64_key, key_id="k1")
        self.assertEqual(len(enc_key), 32)
        self.assertEqual(len(idx_key), 32)
        self.assertNotEqual(enc_key, idx_key)

        env = encrypt_callback("+919876543210", enc_key, key_id="k1")
        self.assertTrue(env.startswith("v2:aes256gcm:k1:"))
        self.assertNotIn("9876543210", env)
        self.assertEqual(decrypt_callback(env, enc_key), "+919876543210")
        self.assertEqual(mask_phone(env), "[REDACTED]")

    def test_tampered_ciphertext_nonce_tag_aad_wrong_and_missing_key_rejected(self):
        enc_key, _ = derive_callback_keys("hex:" + secrets.token_bytes(32).hex(), key_id="k1")
        wrong_key, _ = derive_callback_keys("hex:" + secrets.token_bytes(32).hex(), key_id="k1")
        env = encrypt_callback("+919876543210", enc_key, key_id="k1")
        v, alg, kid, n_b64, c_b64 = env.split(":")

        # Wrong key
        with self.assertRaises(RuleError):
            decrypt_callback(env, wrong_key)
        # Missing key
        with self.assertRaises(RuleError):
            decrypt_callback(env, None)
        # Tampered key_id (AAD mismatch)
        with self.assertRaises(RuleError):
            decrypt_callback(f"{v}:{alg}:k2:{n_b64}:{c_b64}", enc_key)
        # Tampered nonce
        bad_nonce = bytearray(base64.urlsafe_b64decode(n_b64))
        bad_nonce[0] ^= 0xFF
        with self.assertRaises(RuleError):
            decrypt_callback(f"{v}:{alg}:{kid}:{base64.urlsafe_b64encode(bad_nonce).decode()}:{c_b64}", enc_key)
        # Tampered ciphertext
        bad_ct = bytearray(base64.urlsafe_b64decode(c_b64))
        bad_ct[0] ^= 0xFF
        with self.assertRaises(RuleError):
            decrypt_callback(f"{v}:{alg}:{kid}:{n_b64}:{base64.urlsafe_b64encode(bad_ct).decode()}", enc_key)
        # Tampered auth tag (last byte)
        bad_tag = bytearray(base64.urlsafe_b64decode(c_b64))
        bad_tag[-1] ^= 0xFF
        with self.assertRaises(RuleError):
            decrypt_callback(f"{v}:{alg}:{kid}:{n_b64}:{base64.urlsafe_b64encode(bad_tag).decode()}", enc_key)
        # Malformed & unsupported envelopes
        for bad in ("v2:aes256gcm:k1:onlyfour", "v2:chacha20:k1:aa:bb", "v3:aes256gcm:k1:aa:bb"):
            with self.assertRaises(RuleError):
                decrypt_callback(bad, enc_key)

    def test_nonce_uniqueness_over_1000_samples(self):
        enc_key, _ = derive_callback_keys("base64:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii"))
        nonces = {encrypt_callback("+919876543210", enc_key).split(":")[3] for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)

    def test_legacy_enc1_and_plaintext_migrate_to_v2_aead_and_persist(self):
        pw = "legacy-passphrase-2026"
        legacy_ct = _make_legacy_enc1("+919811112222", pw)

        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "mig_v2.db")
            con = sqlite3.connect(db)
            con.executescript(
                """
                CREATE TABLE cases (
                  id TEXT PRIMARY KEY, created REAL, state TEXT, owner TEXT,
                  lat REAL, lon REAL, accuracy_m REAL, landmark TEXT, callback TEXT,
                  incident_type TEXT, context TEXT, media_consent INTEGER, witness_token TEXT,
                  callback_verified INTEGER DEFAULT 0, location_confirmed INTEGER DEFAULT 0,
                  duplicates_checked INTEGER DEFAULT 0, responder TEXT, facility TEXT,
                  task_sent REAL, summary_sent REAL, last_update REAL, merged_into TEXT,
                  escalated INTEGER DEFAULT 0
                );
                """
            )
            con.execute(
                "INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,"
                "incident_type,context,media_consent,witness_token,last_update)"
                " VALUES('RQ-1001',1000,'RECEIVED','unassigned',12.9,80.1,10,'L1',?,'road_crash','',0,'sha256:a',1000)",
                (legacy_ct,),
            )
            con.execute(
                "INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,"
                "incident_type,context,media_consent,witness_token,last_update)"
                " VALUES('RQ-1002',1001,'RECEIVED','unassigned',12.9,80.1,10,'L2','+919833334444','road_crash','',0,'sha256:b',1001)"
            )
            con.commit()
            con.close()

            s = Store(db, data_key=pw, key_id="k1")
            try:
                r1 = s.db.execute("SELECT callback FROM cases WHERE id='RQ-1001'").fetchone()[0]
                r2 = s.db.execute("SELECT callback FROM cases WHERE id='RQ-1002'").fetchone()[0]
                self.assertTrue(r1.startswith("v2:aes256gcm:k1:"))
                self.assertTrue(r2.startswith("v2:aes256gcm:k1:"))
                self.assertNotIn("enc1:", r1)
                self.assertNotIn("9811112222", r1)
                self.assertNotIn("9833334444", r2)
                self.assertEqual(s.get("RQ-1001")["callback"], "+919811112222")
                self.assertEqual(s.get("RQ-1002")["callback"], "+919833334444")

                # Export stays strictly redacted with zero v2 envelope internals
                exp = s.export(limit=10)
                self.assertNotIn("v2:aes256gcm:", exp)
                self.assertNotIn("9811112222", exp)
                self.assertNotIn("9833334444", exp)
                for c in json.loads(exp)["cases"]:
                    self.assertEqual(c["callback_masked"], "[REDACTED]")
            finally:
                s.close()

            # Restart with same key preserves decryption
            s2 = Store(db, data_key=pw, key_id="k1")
            try:
                self.assertEqual(s2.get("RQ-1001")["callback"], "+919811112222")
                self.assertEqual(s2.get("RQ-1002")["callback"], "+919833334444")
            finally:
                s2.close()


if __name__ == "__main__":
    unittest.main()
