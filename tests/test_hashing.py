from __future__ import annotations

import base64
import hashlib
import hmac as hmac_module
import unittest
from unittest import mock

import helpers
import pytokencage
from pytokencage import hashing
from pytokencage._scrypt import scrypt_pure

SCRYPT_FIXTURE = "tc1$scrypt$N=16384,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$JbN2hANm9NOw4h5BRHZnbjzQ6Jr0QwNWojTOC2WgIbU"


class PepperAcceptanceTest(unittest.TestCase):
    def test_bytes_pepper_accepted(self):
        self.assertTrue(pytokencage.validate_pepper(helpers.strong_pepper()).valid)

    def test_bytearray_pepper_accepted_and_copied(self):
        mutable = bytearray(helpers.strong_pepper())
        verifier = pytokencage.TokenVerifier(pepper=mutable)
        mutable[:] = b"\x00" * len(mutable)
        token = "x" * 32
        encoded = verifier.hash(token)
        self.assertTrue(verifier.verify(token, encoded))

    def test_memoryview_pepper_accepted_and_copied(self):
        backing = bytearray(helpers.strong_pepper())
        view = memoryview(backing)
        verifier = pytokencage.TokenVerifier(pepper=view)
        backing[:] = b"\x00" * len(backing)
        token = "x" * 32
        encoded = verifier.hash(token)
        self.assertTrue(verifier.verify(token, encoded))

    def test_text_pepper_accepted_when_strong(self):
        self.assertTrue(pytokencage.validate_pepper(helpers.strong_pepper_text()).valid)

    def test_validate_pepper_reports_metrics(self):
        result = pytokencage.validate_pepper(helpers.strong_pepper())
        self.assertEqual(result.length_bytes, 32)
        self.assertGreaterEqual(result.entropy_bits_per_byte, 3.0)
        self.assertGreaterEqual(result.unique_bytes, 16)


class PepperRejectionMatrixTest(unittest.TestCase):
    pass


def _make_pepper_rejection_test(index, value, expected_code="weak-pepper"):
    def test(self):
        result = pytokencage.validate_pepper(value)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, expected_code)
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.hash_token("x" * 32, pepper=value)
        self.assertEqual(caught.exception.code, pytokencage.ERR_WEAK_PEPPER)
    return test


PEPPER_REJECT_CASES = [
    b"",
    b"a",
    b"a" * 31,
    bytes(range(32)),
    bytes((index % 2) for index in range(32)),
    b"ab" * 16,
    b"a" * 32,
    b"0123456789abcdef0123456789abcdef",
    b"-----BEGIN TEST KEY-----" + b"a" * 16,
    b"OPENSSH PRIVATE KEY" + b"a" * 20,
    b"x" * 257,
]
for pepper_index, pepper_value in enumerate(PEPPER_REJECT_CASES):
    setattr(PepperRejectionMatrixTest, "test_pepper_rejection_%02d" % pepper_index, _make_pepper_rejection_test(pepper_index, pepper_value, "weak-pepper"))


class PepperInvalidTypeTest(unittest.TestCase):
    def test_lone_surrogate_pepper_is_rejected_without_crash(self):
        result = pytokencage.validate_pepper("\ud800" + "A" * 40)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-encoding")
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.hash_token("x" * 32, pepper="\ud800" + "A" * 40)
        self.assertEqual(caught.exception.code, pytokencage.ERR_WEAK_PEPPER)

    def test_object_pepper_is_invalid_type(self):
        result = pytokencage.validate_pepper(object())
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-type")

    def test_none_pepper_is_invalid_type_for_validation(self):
        result = pytokencage.validate_pepper(None)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-type")

    def test_missing_hmac_pepper_is_an_options_error(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.hash_token("x" * 32)
        self.assertEqual(caught.exception.code, pytokencage.ERR_INVALID_OPTIONS)


class HmacHashingTest(unittest.TestCase):
    def test_hmac_envelope_and_digest_match_independent_computation(self):
        pepper = helpers.strong_pepper()
        token = "x" * 32
        encoded = pytokencage.hash_token(token, pepper=pepper, version="v9")
        digest = hmac_module.new(pepper, token.encode("utf-8"), hashlib.sha256).digest()
        expected = "tc1$hmac-sha256$v9$" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        self.assertEqual(encoded, expected)

    def test_hmac_round_trip(self):
        pepper = helpers.strong_pepper()
        token = "x" * 32
        encoded = pytokencage.hash_token(token, pepper=pepper)
        self.assertTrue(pytokencage.verify_token_hash(token, encoded, pepper=pepper))
        self.assertFalse(pytokencage.verify_token_hash("y" * 32, encoded, pepper=pepper))

    def test_wrong_pepper_does_not_verify(self):
        token = "x" * 32
        encoded = pytokencage.hash_token(token, pepper=helpers.strong_pepper())
        self.assertFalse(pytokencage.verify_token_hash(token, encoded, pepper=helpers.strong_pepper(1)))

    def test_hmac_rejects_scrypt_options(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.hash_token("x" * 32, pepper=helpers.strong_pepper(), scrypt={"n": 16384})

    def test_scrypt_rejects_pepper(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.hash_token("123456", algorithm="scrypt", pepper=helpers.strong_pepper())

    def test_hash_rejects_empty_token(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.hash_token("", pepper=helpers.strong_pepper())

    def test_hash_rejects_oversized_token(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.hash_token("x" * 4097, pepper=helpers.strong_pepper())
        self.assertEqual(caught.exception.code, pytokencage.ERR_LIMIT_EXCEEDED)

    def test_verify_oversized_token_returns_false(self):
        pepper = helpers.strong_pepper()
        encoded = pytokencage.hash_token("x" * 32, pepper=pepper)
        self.assertFalse(pytokencage.verify_token_hash("x" * 4097, encoded, pepper=pepper))

    def test_hash_rejects_unencodable_token_as_controlled_input_error(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.hash_token("\ud800" + "x" * 31, pepper=helpers.strong_pepper())
        self.assertEqual(caught.exception.code, pytokencage.ERR_INVALID_INPUT)

    def test_verify_unencodable_token_returns_false_before_hmac(self):
        pepper = helpers.strong_pepper()
        encoded = pytokencage.hash_token("x" * 32, pepper=pepper)
        with mock.patch.object(hashing, "_hmac_sha256") as patched:
            self.assertFalse(pytokencage.verify_token_hash("\ud800" + "x" * 31, encoded, pepper=pepper))
        patched.assert_not_called()

    def test_verify_unencodable_token_returns_false_before_scrypt(self):
        with mock.patch.object(hashing, "scrypt_digest") as patched:
            self.assertFalse(pytokencage.verify_token_hash("\ud800" + "x" * 31, SCRYPT_FIXTURE))
        patched.assert_not_called()

    def test_verify_nonstring_hash_returns_false(self):
        self.assertFalse(pytokencage.verify_token_hash("x" * 32, None, pepper=helpers.strong_pepper()))

    def test_hmac_hash_is_stable_for_same_input(self):
        pepper = helpers.strong_pepper()
        token = "x" * 32
        self.assertEqual(pytokencage.hash_token(token, pepper=pepper), pytokencage.hash_token(token, pepper=pepper))


class HmacMalformedMatrixTest(unittest.TestCase):
    pass


def _valid_hmac_encoded():
    return pytokencage.hash_token("x" * 32, pepper=helpers.strong_pepper())


def _make_malformed_hash_test(index, value):
    def test(self):
        self.assertIsNone(hashing.parse_encoded_hash(value))
        self.assertFalse(pytokencage.verify_token_hash("x" * 32, value, pepper=helpers.strong_pepper()))
    return test


VALID_HMAC = _valid_hmac_encoded()
HMAC_MALFORMED = [
    "",
    None,
    "tc1",
    "tc2$hmac-sha256$v1$" + VALID_HMAC.rsplit("$", 1)[1],
    "tc1$sha256$v1$" + VALID_HMAC.rsplit("$", 1)[1],
    "tc1$hmac-sha256$v1",
    "tc1$hmac-sha256$v1$",
    "tc1$hmac-sha256$v1$AAAA",
    "tc1$hmac-sha256$v1$" + "A" * 42,
    "tc1$hmac-sha256$v1$" + "A" * 44,
    "tc1$hmac-sha256$v1$" + VALID_HMAC.rsplit("$", 1)[1] + "=",
    "tc1$hmac-sha256$v1$" + VALID_HMAC.rsplit("$", 1)[1][:-1] + "!",
    "tc1$hmac-sha256$.v1$" + VALID_HMAC.rsplit("$", 1)[1],
    "tc1$hmac-sha256$" + "v" * 33 + "$" + VALID_HMAC.rsplit("$", 1)[1],
    "tc1$hmac-sha256$v 1$" + VALID_HMAC.rsplit("$", 1)[1],
    VALID_HMAC + "$extra",
    VALID_HMAC.upper(),
    "tc1$hmac-sha256$v1$" + "=" + VALID_HMAC.rsplit("$", 1)[1][1:],
    "x" * 513,
]
for malformed_index, malformed_value in enumerate(HMAC_MALFORMED):
    setattr(HmacMalformedMatrixTest, "test_malformed_hmac_%02d" % malformed_index, _make_malformed_hash_test(malformed_index, malformed_value))


class ScryptParamsMatrixTest(unittest.TestCase):
    pass


def _make_scrypt_param_test(index, n, r, p, expected):
    def test(self):
        params = hashing.ScryptParams(n, r, p)
        self.assertEqual(pytokencage.validate_scrypt_params(params), expected)
        if not expected:
            with self.assertRaises(pytokencage.TokenCageError):
                hashing.normalize_scrypt_options({"n": n, "r": r, "p": p})
    return test


SCRYPT_CASES = []
for n_value, n_expected in ((0, False), (8192, False), (16383, False), (16384, True), (32768, True), (65536, True), (131072, False), (1 << 30, False), (True, False), ("16384", False)):
    SCRYPT_CASES.append((n_value, 8, 1, n_expected))
for r_value, r_expected in ((0, False), (7, False), (8, True), (16, True), (17, False), (True, False), ("8", False)):
    SCRYPT_CASES.append((16384, r_value, 1, r_expected))
for p_value, p_expected in ((0, False), (1, True), (4, True), (5, False), (True, False), ("1", False)):
    SCRYPT_CASES.append((16384, 8, p_value, p_expected))
SCRYPT_CASES.extend([
    (65536, 16, 1, False),
    (65536, 8, 4, False),
    (32768, 16, 1, True),
    (32768, 8, 2, True),
    (16384, 16, 4, False),
])
for scrypt_index, (n_value, r_value, p_value, expected) in enumerate(SCRYPT_CASES):
    setattr(
        ScryptParamsMatrixTest,
        "test_scrypt_param_case_%02d" % scrypt_index,
        _make_scrypt_param_test(scrypt_index, n_value, r_value, p_value, expected),
    )


class ScryptEncodingTest(unittest.TestCase):
    def test_valid_fixture_parses_before_derivation(self):
        parsed = hashing.parse_encoded_hash(SCRYPT_FIXTURE)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.params.n, 16384)
        self.assertEqual(parsed.params.r, 8)
        self.assertEqual(parsed.params.p, 1)
        self.assertEqual(len(parsed.salt), 16)
        self.assertEqual(len(parsed.digest), 32)

    def test_pure_scrypt_rfc7914_small_vector(self):
        digest = scrypt_pure(b"", b"", 16, 1, 1, 64).hex()
        self.assertEqual(
            digest,
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
            "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
        )

    def test_pure_scrypt_matches_native_on_small_parameter_matrix(self):
        if not hashing.NATIVE_SCRYPT_AVAILABLE:
            self.skipTest("hashlib.scrypt is unavailable on this Python build")
        cases = (
            (b"", b"", 16, 1, 1, 64),
            (b"password", b"NaCl", 16, 2, 2, 64),
            (b"password", b"NaCl", 32, 4, 3, 32),
            (b"byte oriented input", b"not-a-real-salt", 64, 3, 2, 48),
        )
        for password, salt, n_value, r_value, p_value, dklen in cases:
            with self.subTest(n=n_value, r=r_value, p=p_value, dklen=dklen):
                pure = scrypt_pure(password, salt, n_value, r_value, p_value, dklen)
                native = hashlib.scrypt(
                    password,
                    salt=salt,
                    n=n_value,
                    r=r_value,
                    p=p_value,
                    dklen=dklen,
                    maxmem=64 * 1024 * 1024,
                )
                self.assertEqual(pure, native)

    def test_scrypt_round_trip(self):
        if hashing.NATIVE_SCRYPT_AVAILABLE:
            self.assertTrue(pytokencage.verify_token_hash("correct horse", SCRYPT_FIXTURE))
            self.assertFalse(pytokencage.verify_token_hash("wrong horse", SCRYPT_FIXTURE))
            return

        def fake_digest(secret, salt, params):
            return hashlib.sha256(b"test-only-scrypt" + secret.encode("utf-8") + salt).digest()

        with mock.patch.object(hashing, "scrypt_digest", side_effect=fake_digest):
            salt = bytes(range(16))
            digest = fake_digest("correct horse", salt, hashing.ScryptParams())
            encoded = "tc1$scrypt$N=16384,r=8,p=1$" + base64.urlsafe_b64encode(salt).decode("ascii").rstrip("=") + "$" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            self.assertTrue(pytokencage.verify_token_hash("correct horse", encoded))
            self.assertFalse(pytokencage.verify_token_hash("wrong horse", encoded))

    def test_scrypt_hashing_shape(self):
        if hashing.NATIVE_SCRYPT_AVAILABLE:
            encoded = pytokencage.hash_token("123456", algorithm="scrypt")
            self.assertTrue(encoded.startswith("tc1$scrypt$N=16384,r=8,p=1$"))
            self.assertTrue(pytokencage.verify_token_hash("123456", encoded))
            return

        def fake_digest(secret, salt, params):
            return hashlib.sha256(b"test-only-scrypt" + secret.encode("utf-8") + salt).digest()

        with mock.patch.object(hashing, "scrypt_digest", side_effect=fake_digest):
            encoded = pytokencage.hash_token("123456", algorithm="scrypt")
            self.assertTrue(encoded.startswith("tc1$scrypt$N=16384,r=8,p=1$"))
            self.assertTrue(pytokencage.verify_token_hash("123456", encoded))

    def test_scrypt_hash_rejects_invalid_params_before_work(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.hash_token("123456", algorithm="scrypt", scrypt={"n": 1 << 30, "r": 8, "p": 1})

    def test_uppercase_N_mapping_is_accepted(self):
        params = hashing.normalize_scrypt_options({"N": 16384, "r": 8, "p": 1})
        self.assertEqual(params.n, 16384)

    def test_lowercase_and_uppercase_n_conflict(self):
        with self.assertRaises(pytokencage.TokenCageError):
            hashing.normalize_scrypt_options({"n": 16384, "N": 16384})


class ScryptDoSMatrixTest(unittest.TestCase):
    pass


def _scrypt_encoded(n_value, r_value=8, p_value=1):
    return "tc1$scrypt$N=%s,r=%s,p=%s$%s$%s" % (n_value, r_value, p_value, "A" * 22, "A" * 43)


def _make_scrypt_dos_test(index, encoded):
    def test(self):
        self.assertIsNone(hashing.parse_encoded_hash(encoded))
        self.assertFalse(pytokencage.verify_token_hash("123456", encoded))
    return test


SCRYPT_DOS_CASES = [
    _scrypt_encoded(1 << 20),
    _scrypt_encoded(1 << 30),
    _scrypt_encoded(999999999999999999999),
    _scrypt_encoded(16384, 1024, 1),
    _scrypt_encoded(16384, 8, 1024),
    _scrypt_encoded("016384"),
    _scrypt_encoded(16384, 8, 1).replace("N=16384", "N=16384x"),
    _scrypt_encoded(16384, 8, 1).replace("A" * 22, "A" * 21),
    _scrypt_encoded(16384, 8, 1).replace("A" * 43, "A" * 42),
]
for dos_index, dos_value in enumerate(SCRYPT_DOS_CASES):
    setattr(ScryptDoSMatrixTest, "test_scrypt_dos_rejection_%02d" % dos_index, _make_scrypt_dos_test(dos_index, dos_value))


class ScryptDerivationGuardTest(unittest.TestCase):
    def test_oversized_scrypt_parameters_return_before_derivation(self):
        encoded = _scrypt_encoded(1 << 30)
        with mock.patch.object(hashing, "scrypt_digest") as patched:
            self.assertFalse(pytokencage.verify_token_hash("123456", encoded))
        patched.assert_not_called()

    def test_maximum_valid_scrypt_parameters_still_parse(self):
        parsed = hashing.parse_encoded_hash(_scrypt_encoded(65536, 8, 1))
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.params.n, 65536)


if __name__ == "__main__":
    unittest.main()
