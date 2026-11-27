from __future__ import annotations

import dataclasses
import unittest
from unittest import mock

import helpers
import pytokencage
from pytokencage import hashing


class RotationBehaviorTest(unittest.TestCase):
    def setUp(self):
        self.old_pepper = helpers.strong_pepper()
        self.current_pepper = helpers.strong_pepper(1)
        self.verifier = pytokencage.TokenVerifier(
            peppers={"v2": self.current_pepper, "v1": self.old_pepper},
            current_version="v2",
        )

    def test_single_pepper_defaults_to_v1(self):
        verifier = pytokencage.TokenVerifier(pepper=self.old_pepper)
        self.assertEqual(verifier.current_version, "v1")
        token = "x" * 32
        self.assertTrue(verifier.verify(token, verifier.hash(token)))

    def test_old_version_valid_and_needs_rehash(self):
        token = "x" * 32
        old_hash = pytokencage.hash_token(token, pepper=self.old_pepper, version="v1")
        result = self.verifier.verify_and_rotate(token, old_hash)
        self.assertTrue(result.valid)
        self.assertTrue(result.needs_rehash)
        self.assertIsNotNone(result.next_hash)
        self.assertEqual(result.version, "v1")
        self.assertIn("$v2$", result.next_hash)
        self.assertTrue(self.verifier.verify(token, result.next_hash))

    def test_current_version_valid_without_rehash(self):
        token = "x" * 32
        current_hash = self.verifier.hash(token)
        result = self.verifier.verify_and_rotate(token, current_hash)
        self.assertTrue(result.valid)
        self.assertFalse(result.needs_rehash)
        self.assertIsNone(result.next_hash)
        self.assertEqual(result.version, "v2")

    def test_wrong_token_never_produces_next_hash(self):
        token = "x" * 32
        old_hash = pytokencage.hash_token(token, pepper=self.old_pepper, version="v1")
        result = self.verifier.verify_and_rotate("y" * 32, old_hash)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "hash-mismatch")
        self.assertFalse(result.needs_rehash)
        self.assertIsNone(result.next_hash)

    def test_unknown_version_is_safe(self):
        token = "x" * 32
        unknown_hash = pytokencage.hash_token(token, pepper=self.old_pepper, version="v9")
        result = self.verifier.verify_and_rotate(token, unknown_hash)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "unknown-key-version")
        self.assertEqual(result.version, "v9")

    def test_unknown_version_performs_dummy_hmac(self):
        token = "x" * 32
        unknown_hash = pytokencage.hash_token(token, pepper=self.old_pepper, version="v9")
        with mock.patch.object(hashing, "_hmac_sha256", wraps=hashing._hmac_sha256) as patched:
            result = self.verifier.verify_and_rotate(token, unknown_hash)
        self.assertEqual(result.code, "unknown-key-version")
        self.assertEqual(patched.call_count, 1)

    def test_malformed_hash_performs_no_hmac(self):
        with mock.patch.object(hashing, "_hmac_sha256", wraps=hashing._hmac_sha256) as patched:
            result = self.verifier.verify_and_rotate("x" * 32, "not-a-hash")
        self.assertEqual(result.code, "invalid-hash")
        self.assertEqual(patched.call_count, 0)

    def test_scrypt_hash_is_unsupported_for_rotation(self):
        result = self.verifier.verify_and_rotate("123456", "tc1$scrypt$N=16384,r=8,p=1$" + "A" * 22 + "$" + "A" * 43)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "unsupported-algorithm")

    def test_result_exposes_prefix_and_key_id_for_valid_format(self):
        details = pytokencage.generate_token_details("acme", key_id=True)
        old_hash = pytokencage.hash_token(details.token, pepper=self.old_pepper, version="v1")
        result = self.verifier.verify_and_rotate(details.token, old_hash)
        self.assertTrue(result.valid)
        self.assertEqual(result.prefix, "acme")
        self.assertEqual(result.key_id, details.key_id)

    def test_result_leaves_metadata_none_for_opaque_secret(self):
        token = "not a formatted opaque secret"
        old_hash = pytokencage.hash_token(token, pepper=self.old_pepper, version="v1")
        result = self.verifier.verify_and_rotate(token, old_hash)
        self.assertTrue(result.valid)
        self.assertIsNone(result.prefix)
        self.assertIsNone(result.key_id)

    def test_verify_result_is_frozen(self):
        token = "x" * 32
        result = self.verifier.verify_and_rotate(token, self.verifier.hash(token))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.valid = False

    def test_verifier_is_immutable(self):
        with self.assertRaises(AttributeError):
            self.verifier.current_version = "v1"

    def test_verifier_repr_does_not_expose_pepper(self):
        rendered = repr(self.verifier)
        self.assertNotIn(repr(self.old_pepper), rendered)
        self.assertNotIn(repr(self.current_pepper), rendered)

    def test_top_level_verify_and_rotate(self):
        token = "x" * 32
        encoded = pytokencage.hash_token(token, pepper=self.old_pepper, version="v1")
        result = pytokencage.verify_and_rotate(
            token,
            encoded,
            peppers={"v2": self.current_pepper, "v1": self.old_pepper},
            current_version="v2",
        )
        self.assertTrue(result.valid)
        self.assertTrue(result.needs_rehash)


    def test_mapping_config_is_accepted(self):
        token = "x" * 32
        encoded = pytokencage.hash_token(token, pepper=self.old_pepper, version="v1")
        config = {"peppers": {"v2": self.current_pepper, "v1": self.old_pepper}, "current_version": "v2"}
        verifier = pytokencage.create_token_verifier(config)
        self.assertTrue(verifier.verify(token, encoded))
        self.assertTrue(pytokencage.verify_token_hash(token, encoded, config))
        self.assertTrue(pytokencage.verify_and_rotate(token, encoded, config).valid)

    def test_mapping_config_unknown_key_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_verifier({"pepper": self.old_pepper, "unexpected": True})

    def test_mixed_type_unknown_config_keys_are_controlled_errors(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_verifier({"pepper": self.old_pepper, "unexpected": True, 7: True})

    def test_mapping_config_duplicate_key_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_verifier({"pepper": self.old_pepper}, pepper=self.current_pepper)

    def test_has_version(self):
        self.assertTrue(self.verifier.has_version("v1"))
        self.assertTrue(self.verifier.has_version("v2"))
        self.assertFalse(self.verifier.has_version("v9"))
        self.assertFalse(self.verifier.has_version(None))


class VersionLabelMatrixTest(unittest.TestCase):
    pass


def _make_version_test(index, version, expected):
    def test(self):
        if expected:
            verifier = pytokencage.TokenVerifier(pepper=helpers.strong_pepper(), version=version)
            self.assertEqual(verifier.current_version, version)
        else:
            with self.assertRaises(pytokencage.TokenCageError):
                pytokencage.TokenVerifier(pepper=helpers.strong_pepper(), version=version)
    return test


VERSION_CASES = [
    ("v1", True), ("v2.1", True), ("release-2026_01", True), ("A", True), ("z" * 32, True),
    ("", False), ("_v1", False), (".v1", False), ("-v1", False), ("v 1", False),
    ("v/1", False), ("v\n1", False), ("v" * 33, False), (7, False),
]
for version_index, (version_value, version_expected) in enumerate(VERSION_CASES):
    setattr(VersionLabelMatrixTest, "test_version_label_%02d" % version_index, _make_version_test(version_index, version_value, version_expected))


class VerifierConfigurationTest(unittest.TestCase):
    def test_multiple_peppers_require_current_version(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.TokenVerifier(peppers={"v1": helpers.strong_pepper(), "v2": helpers.strong_pepper(1)})
        self.assertEqual(caught.exception.code, pytokencage.ERR_INVALID_OPTIONS)

    def test_current_version_must_exist(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.TokenVerifier(peppers={"v1": helpers.strong_pepper()}, current_version="v2")

    def test_single_pepper_and_map_conflict(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.TokenVerifier(pepper=helpers.strong_pepper(), peppers={"v1": helpers.strong_pepper()})

    def test_empty_pepper_map_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.TokenVerifier(peppers={})

    def test_32_versions_accepted(self):
        peppers = {"v%02d" % index: helpers.strong_pepper(index) for index in range(32)}
        verifier = pytokencage.TokenVerifier(peppers=peppers, current_version="v31")
        self.assertEqual(len(verifier.versions), 32)

    def test_33_versions_rejected(self):
        peppers = {"v%02d" % index: helpers.strong_pepper(index) for index in range(33)}
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.TokenVerifier(peppers=peppers, current_version="v32")

    def test_non_mapping_peppers_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.TokenVerifier(peppers=[("v1", helpers.strong_pepper())])

    def test_weak_versioned_pepper_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.TokenVerifier(peppers={"v1": b"a"}, current_version="v1")
        self.assertEqual(caught.exception.code, pytokencage.ERR_WEAK_PEPPER)

    def test_versions_tuple_cannot_mutate_mapping(self):
        verifier = pytokencage.TokenVerifier(pepper=helpers.strong_pepper())
        self.assertIsInstance(verifier.versions, tuple)
        with self.assertRaises((AttributeError, TypeError)):
            verifier.versions[0] = "v9"


if __name__ == "__main__":
    unittest.main()
