from __future__ import annotations

import unittest
import zlib

import helpers
import pytokencage
from pytokencage import tokens as token_module

KEY_ID = "AbC1234567"
PREFIX = "tk_live"
SECRET = helpers.fixed_secret(43)


def mutate_body(token, index, replacement):
    left, body = token.rsplit("_", 1)
    changed = helpers.replace_char(body, index, replacement)
    return left + "_" + changed


class SingleBitCorruptionTest(unittest.TestCase):
    pass


def _make_single_bit_test(position, with_key_id):
    def test(self):
        key_id = KEY_ID if with_key_id else None
        token = helpers.build_token(PREFIX, SECRET, key_id)
        replacement = helpers.one_bit_partner(SECRET[position])
        corrupted = mutate_body(token, position, replacement)
        result = pytokencage.inspect_token(corrupted)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "checksum-mismatch")
        self.assertEqual(result.prefix, PREFIX)
        self.assertEqual(result.key_id, key_id)
    return test


for bit_position in range(43):
    setattr(SingleBitCorruptionTest, "test_single_bit_plain_%02d" % bit_position, _make_single_bit_test(bit_position, False))
    setattr(SingleBitCorruptionTest, "test_single_bit_keyed_%02d" % bit_position, _make_single_bit_test(bit_position, True))


class AdjacentTranspositionTest(unittest.TestCase):
    pass


def _make_transposition_test(position):
    def test(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        left, body = token.rsplit("_", 1)
        corrupted = left + "_" + helpers.swap_adjacent(body[:-6], position) + body[-6:]
        result = pytokencage.inspect_token(corrupted)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "checksum-mismatch")
    return test


for swap_position in range(42):
    setattr(AdjacentTranspositionTest, "test_adjacent_transposition_%02d" % swap_position, _make_transposition_test(swap_position))


class ChecksumCharacterMutationTest(unittest.TestCase):
    pass


def _make_checksum_mutation_test(position):
    def test(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        left, body = token.rsplit("_", 1)
        checksum_index = len(body) - 6 + position
        replacement = helpers.one_bit_partner(body[checksum_index])
        corrupted = left + "_" + helpers.replace_char(body, checksum_index, replacement)
        result = pytokencage.inspect_token(corrupted)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "checksum-mismatch")
    return test


for checksum_position in range(6):
    setattr(ChecksumCharacterMutationTest, "test_checksum_character_%d_mutation" % checksum_position, _make_checksum_mutation_test(checksum_position))


class PrefixMutationTest(unittest.TestCase):
    pass


def _make_prefix_mutation_test(index, replacement):
    def test(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        original = PREFIX[index]
        chosen = replacement
        if original == chosen:
            chosen = "q"
        mutated_prefix = helpers.replace_char(PREFIX, index, chosen)
        mutated_token = token.replace(PREFIX + "_", mutated_prefix + "_", 1)
        result = pytokencage.inspect_token(mutated_token)
        self.assertFalse(result.valid)
        self.assertIn(result.code, {"checksum-mismatch", "invalid-prefix"})
    return test


for prefix_index, prefix_replacement in enumerate("zqmxa"):
    setattr(PrefixMutationTest, "test_prefix_mutation_%02d" % prefix_index, _make_prefix_mutation_test(prefix_index, prefix_replacement))


class TokenFormatTest(unittest.TestCase):

    def test_cross_language_reference_vector(self):
        token = "acct_R5BO6UF71Pme9rxnzpBYZKpqWk2914wmjjYQR74ixV72t1GXR"
        result = pytokencage.inspect_token(token)
        self.assertTrue(result.valid)
        self.assertEqual(result.prefix, "acct")
        self.assertFalse(result.has_key_id)
        self.assertEqual(result.entropy_bits, 256)

    def test_checksum_matches_public_payload_contract_plain(self):
        expected = zlib.crc32(("tc1\n" + PREFIX + "\n" + "\n" + SECRET).encode("ascii")) & 0xFFFFFFFF
        encoded = token_module._encode_base62_uint32(expected)
        self.assertEqual(pytokencage.token_checksum(PREFIX, None, SECRET), encoded)
        self.assertEqual(len(encoded), 6)

    def test_checksum_matches_public_payload_contract_keyed(self):
        expected = zlib.crc32(("tc1\n" + PREFIX + "\n" + KEY_ID + "\n" + SECRET).encode("ascii")) & 0xFFFFFFFF
        encoded = token_module._encode_base62_uint32(expected)
        self.assertEqual(pytokencage.token_checksum(PREFIX, KEY_ID, SECRET), encoded)

    def test_zero_crc_encodes_as_six_zeroes(self):
        self.assertEqual(token_module._encode_base62_uint32(0), "000000")

    def test_max_crc_is_six_base62_chars(self):
        self.assertEqual(len(token_module._encode_base62_uint32(0xFFFFFFFF)), 6)

    def test_plain_round_trip(self):
        token = helpers.build_token(PREFIX, SECRET)
        result = pytokencage.inspect_token(token)
        self.assertTrue(result.valid)
        self.assertEqual(result.prefix, PREFIX)
        self.assertIsNone(result.key_id)
        self.assertFalse(result.has_key_id)
        self.assertEqual(result.secret_length, len(SECRET))

    def test_keyed_round_trip_with_underscored_prefix(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token)
        self.assertTrue(result.valid)
        self.assertEqual(result.prefix, PREFIX)
        self.assertEqual(result.key_id, KEY_ID)
        self.assertTrue(result.has_key_id)

    def test_lowercase_ten_character_prefix_segment_is_not_key_id(self):
        prefix = "acme_abcdef1234"
        token = helpers.build_token(prefix, SECRET)
        result = pytokencage.inspect_token(token)
        self.assertTrue(result.valid)
        self.assertEqual(result.prefix, prefix)
        self.assertIsNone(result.key_id)

    def test_expected_prefix_match(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        self.assertTrue(pytokencage.inspect_token(token, prefix=PREFIX).valid)

    def test_expected_prefix_mismatch(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token, prefix="other")
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "prefix-mismatch")

    def test_expected_key_id_missing(self):
        token = helpers.build_token(PREFIX, SECRET)
        result = pytokencage.inspect_token(token, key_id=True)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "key-id-missing")

    def test_unexpected_key_id_rejected(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token, key_id=False)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "key-id-unexpected")

    def test_inspection_contains_no_secret_material_field(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token)
        self.assertFalse(hasattr(result, "secret"))
        self.assertNotIn("secret", result.to_dict())
        self.assertNotIn(SECRET, repr(result))
        self.assertNotIn(SECRET, result.to_json())

    def test_inspection_redaction_copies_no_secret_suffix(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token)
        self.assertEqual(result.redacted, PREFIX + "_" + KEY_ID + "_...")
        self.assertNotIn(SECRET[-4:], result.redacted)
        self.assertNotIn(SECRET[-4:], result.to_json())

    def test_generated_details_repr_redacts_token(self):
        details = pytokencage.generate_token_details("acme", key_id=True)
        self.assertNotIn(details.token, repr(details))
        self.assertIn(details.redacted, repr(details))

    def test_max_length_rejection(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token, max_length=len(token) - 1)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "too-long")

    def test_max_length_accepts_exact_token(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token, max_length=len(token))
        self.assertTrue(result.valid)

    def test_whitespace_is_invalid(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        result = pytokencage.inspect_token(token[:-1] + " ")
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-character")

    def test_empty_token_is_invalid(self):
        self.assertEqual(pytokencage.inspect_token("").code, "invalid-shape")

    def test_non_string_is_invalid(self):
        self.assertEqual(pytokencage.inspect_token(None).code, "invalid-type")

    def test_missing_separator_is_invalid(self):
        self.assertEqual(pytokencage.inspect_token("abcdef").code, "invalid-shape")

    def test_non_base62_body_is_invalid(self):
        token = helpers.build_token(PREFIX, SECRET, KEY_ID)
        left, _body = token.rsplit("_", 1)
        bad = left + "_" + "!" + SECRET[1:] + "000000"
        self.assertEqual(pytokencage.inspect_token(bad).code, "invalid-character")

    def test_short_body_is_invalid(self):
        self.assertEqual(pytokencage.inspect_token("acme_abc123").code, "invalid-shape")

    def test_generate_requires_valid_entropy_floor(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.generate_token("acme", bytes=15)
        self.assertEqual(caught.exception.code, pytokencage.ERR_WEAK_ENTROPY)

    def test_generate_rejects_entropy_above_max(self):
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.generate_token("acme", bytes=65)
        self.assertEqual(caught.exception.code, pytokencage.ERR_INVALID_OPTIONS)


class PrefixValidationMatrixTest(unittest.TestCase):
    pass


def _make_valid_prefix_test(prefix):
    def test(self):
        result = pytokencage.validate_prefix(prefix)
        self.assertTrue(result.valid, result)
    return test


for valid_prefix in ("ac", "acme", "a1", "tk_live", "a" + "x" * 23, "z9_slow_2"):
    safe_name = "".join(char if char.isalnum() else "_" for char in valid_prefix)
    setattr(PrefixValidationMatrixTest, "test_valid_prefix_" + safe_name, _make_valid_prefix_test(valid_prefix))


class InvalidPrefixMatrixTest(unittest.TestCase):
    pass


def _make_invalid_prefix_test(index, prefix):
    def test(self):
        result = pytokencage.validate_prefix(prefix)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-format")
    return test


INVALID_PREFIXES = (
    "", "a", "Aac", "1ac", "_ac", "ac_", "a__c", "a-c", "a.c", "a c", "a/c",
    "a" + "x" * 24, "éé", "ac\n", "ac\t", "ACME", "a$", "a*", "a%", "a!",
)
for invalid_index, invalid_prefix in enumerate(INVALID_PREFIXES):
    setattr(InvalidPrefixMatrixTest, "test_invalid_prefix_%02d" % invalid_index, _make_invalid_prefix_test(invalid_index, invalid_prefix))


class VendorPrefixMatrixTest(unittest.TestCase):
    pass


def _make_vendor_test(index, prefix):
    def test(self):
        result = pytokencage.validate_prefix(prefix)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "vendor-prefix")
        self.assertTrue(result.vendor_like)
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            pytokencage.generate_token(prefix)
        self.assertEqual(caught.exception.code, pytokencage.ERR_VENDOR_PREFIX)
    return test


for vendor_index, vendor_prefix in enumerate(sorted(token_module.VENDOR_LIKE_PREFIXES)):
    setattr(VendorPrefixMatrixTest, "test_vendor_prefix_%02d" % vendor_index, _make_vendor_test(vendor_index, vendor_prefix))


class KeyIdValidationMatrixTest(unittest.TestCase):
    pass


def _make_key_id_test(index, key_id, expected):
    def test(self):
        self.assertEqual(pytokencage.validate_key_id(key_id).valid, expected)
    return test


KEY_ID_CASES = (
    ("AbC1234567", True),
    ("Z000000000", True),
    ("abc1234567", False),
    ("AbC123456", False),
    ("AbC12345678", False),
    ("AbC12345!7", False),
    ("", False),
    (None, False),
    (1234567890, False),
    ("abC_______", False),
)
for key_index, (key_value, key_expected) in enumerate(KEY_ID_CASES):
    setattr(KeyIdValidationMatrixTest, "test_key_id_case_%02d" % key_index, _make_key_id_test(key_index, key_value, key_expected))


class VendorAllowanceTest(unittest.TestCase):
    def test_vendor_like_prefix_can_be_explicitly_allowed_with_warning(self):
        result = pytokencage.validate_prefix("sk_live", allow_vendor_like_prefix=True)
        self.assertTrue(result.valid)
        self.assertTrue(result.vendor_like)
        self.assertTrue(result.warnings)
        details = pytokencage.generate_token_details("sk_live", allow_vendor_like_prefix=True)
        self.assertTrue(details.warnings)
        self.assertTrue(pytokencage.inspect_token(details.token, allow_vendor_like_prefix=True).valid)

    def test_prefix_extension_at_underscore_is_blocked(self):
        self.assertEqual(pytokencage.validate_prefix("ghp_custom").code, "vendor-prefix")

    def test_similar_prefix_without_separator_is_allowed(self):
        self.assertTrue(pytokencage.validate_prefix("npmcafe").valid)


if __name__ == "__main__":
    unittest.main()
