from __future__ import annotations

import unittest
from unittest import mock

import helpers
import pytokencage
from pytokencage import hashing
from pytokencage.cage import TokenCage


class TokenCageTest(unittest.TestCase):
    def setUp(self):
        self.old_pepper = helpers.strong_pepper()
        self.current_pepper = helpers.strong_pepper(1)
        self.cage = TokenCage(
            "acme",
            key_id=True,
            peppers={"v2": self.current_pepper, "v1": self.old_pepper},
            current_version="v2",
        )

    def test_generate_matches_cage_shape(self):
        details = self.cage.generate()
        self.assertEqual(details.prefix, "acme")
        self.assertTrue(details.has_key_id)
        self.assertTrue(self.cage.is_valid_format(details.token))
        inspection = self.cage.inspect(details.token)
        self.assertTrue(inspection.valid)
        self.assertEqual(inspection.key_id, details.key_id)

    def test_generate_byte_override(self):
        details = self.cage.generate(bytes=16)
        self.assertEqual(details.bytes, 16)
        self.assertTrue(self.cage.inspect(details.token).valid)

    def test_generate_byte_override_respects_length_cap(self):
        cage = TokenCage("acme", key_id=True, max_token_length=70, pepper=helpers.strong_pepper())
        with self.assertRaises(pytokencage.TokenCageError):
            cage.generate(bytes=64)

    def test_constructor_rejects_impossible_length_cap(self):
        with self.assertRaises(pytokencage.TokenCageError):
            TokenCage("acme", key_id=True, bytes=64, max_token_length=60, pepper=helpers.strong_pepper())

    def test_cage_immutable(self):
        with self.assertRaises(AttributeError):
            self.cage.prefix = "other"

    def test_cage_repr_has_no_pepper(self):
        rendered = repr(self.cage)
        self.assertIn("acme", rendered)
        self.assertNotIn(repr(self.current_pepper), rendered)

    def test_versions_exposed_without_pepper(self):
        self.assertEqual(set(self.cage.versions), {"v1", "v2"})
        self.assertEqual(self.cage.current_version, "v2")

    def test_hash_verify_round_trip(self):
        details = self.cage.generate()
        encoded = self.cage.hash(details.token)
        self.assertTrue(self.cage.verify(details.token, encoded))
        self.assertFalse(self.cage.verify("wrong", encoded))

    def test_hash_rejects_token_outside_cage_shape(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            self.cage.hash("wrong")
        self.assertEqual(caught.exception.code, pytokencage.ERR_INVALID_TOKEN)

    def test_verify_rejects_hash_of_token_outside_cage_shape(self):
        encoded = pytokencage.hash_token("wrong", pepper=self.current_pepper, version="v2")
        with mock.patch.object(hashing, "_hmac_sha256", wraps=hashing._hmac_sha256) as patched:
            self.assertFalse(self.cage.verify("wrong", encoded))
        self.assertEqual(patched.call_count, 0)

    def test_verify_and_rotate_rejects_bad_format_before_hmac(self):
        encoded = self.cage.hash(self.cage.generate().token)
        with mock.patch.object(hashing, "_hmac_sha256", wraps=hashing._hmac_sha256) as patched:
            result = self.cage.verify_and_rotate("not-a-token", encoded)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-format")
        self.assertEqual(patched.call_count, 0)

    def test_verify_and_rotate_old_pepper(self):
        details = self.cage.generate()
        old_hash = pytokencage.hash_token(details.token, pepper=self.old_pepper, version="v1")
        result = self.cage.verify_and_rotate(details.token, old_hash)
        self.assertTrue(result.valid)
        self.assertTrue(result.needs_rehash)
        self.assertIsNotNone(result.next_hash)

    def test_no_pepper_configuration_fails_closed(self):
        cage = TokenCage("acme")
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            cage.hash("x" * 32)
        self.assertEqual(caught.exception.code, pytokencage.ERR_CONFIGURATION)

    def test_create_and_verify_record(self):
        details = self.cage.generate()
        record = self.cage.create_record(details.token, scopes=["read"], ttl_seconds=3600)
        result = self.cage.verify_record(details.token, record, required_scopes=["read"])
        self.assertTrue(result.valid)

    def test_verify_record_rotation_metadata(self):
        details = self.cage.generate()
        record = pytokencage.create_token_record(details.token, pepper=self.old_pepper, version="v1")
        result = self.cage.verify_record(details.token, record)
        self.assertTrue(result.valid)
        self.assertTrue(result.needs_rehash)

    def test_create_record_protected_options_rejected(self):
        details = self.cage.generate()
        for key in ("prefix", "key_id", "pepper", "peppers", "current_version"):
            with self.subTest(key=key):
                with self.assertRaises(pytokencage.TokenCageError):
                    self.cage.create_record(details.token, **{key: "bad"})

    def test_verify_record_protected_options_rejected(self):
        details = self.cage.generate()
        record = self.cage.create_record(details.token)
        for key in ("prefix", "key_id", "pepper", "peppers", "current_version"):
            with self.subTest(key=key):
                with self.assertRaises(pytokencage.TokenCageError):
                    self.cage.verify_record(details.token, record, **{key: "bad"})

    def test_redact_uses_cage_expectations(self):
        details = self.cage.generate()
        self.assertEqual(self.cage.redact(details.token), pytokencage.redact_token(details.token))
        other = pytokencage.generate_token("other", key_id=True)
        self.assertEqual(self.cage.redact(other), "[REDACTED]")

    def test_create_token_cage_factory(self):
        cage = pytokencage.create_token_cage("acme", pepper=helpers.strong_pepper())
        self.assertIsInstance(cage, TokenCage)


if __name__ == "__main__":
    unittest.main()
