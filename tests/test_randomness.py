from __future__ import annotations

import math
import unittest
from unittest import mock

import pytokencage
from pytokencage import tokens as token_module


class Base62ByteMappingTest(unittest.TestCase):
    pass


def _make_mapping_test(byte):
    def test(self):
        with mock.patch.object(token_module.secrets, "token_bytes", return_value=bytes([byte]) * 16) as mocked:
            value = token_module._random_base62(1)
        self.assertEqual(value, token_module.BASE62_ALPHABET[byte % 62])
        mocked.assert_called_once()
    return test


for test_byte in range(248):
    setattr(Base62ByteMappingTest, "test_accepted_byte_%03d_maps_unbiasedly" % test_byte, _make_mapping_test(test_byte))


class Base62RejectionTest(unittest.TestCase):
    pass


def _make_rejection_test(byte):
    def test(self):
        calls = [bytes([byte]) * 16, b"\x00" * 16]

        def fake_random(length):
            return calls.pop(0)

        with mock.patch.object(token_module.secrets, "token_bytes", side_effect=fake_random) as mocked:
            value = token_module._random_base62(1)
        self.assertEqual(value, "0")
        self.assertEqual(mocked.call_count, 2)
    return test


for rejected_byte in range(248, 256):
    setattr(Base62RejectionTest, "test_rejected_byte_%03d_is_resampled" % rejected_byte, _make_rejection_test(rejected_byte))


class EntropyByteMatrixTest(unittest.TestCase):
    pass


def _make_entropy_test(byte_count):
    def test(self):
        details = pytokencage.generate_token_details("acme", bytes=byte_count)
        expected_length = int(math.ceil(byte_count * 8 / math.log2(62)))
        self.assertEqual(details.bytes, byte_count)
        self.assertEqual(details.secret_length, expected_length)
        self.assertGreaterEqual(details.entropy_bits, byte_count * 8)
        inspection = pytokencage.inspect_token(details.token)
        self.assertTrue(inspection.valid)
        self.assertEqual(inspection.secret_length, expected_length)
    return test


for entropy_bytes in range(16, 65):
    setattr(EntropyByteMatrixTest, "test_entropy_bytes_%02d_shape" % entropy_bytes, _make_entropy_test(entropy_bytes))


class RandomnessBehaviorTest(unittest.TestCase):
    def test_generated_tokens_are_unique_in_small_sample(self):
        values = {pytokencage.generate_token("acme") for _ in range(32)}
        self.assertEqual(len(values), 32)

    def test_requested_length_is_exact(self):
        for length in (1, 2, 10, 43, 87):
            self.assertEqual(len(token_module._random_base62(length)), length)

    def test_alphabet_has_expected_order(self):
        self.assertEqual(pytokencage.BASE62_ALPHABET, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")

    def test_rejection_threshold_matches_unbiased_partition(self):
        self.assertEqual(pytokencage.BASE62_REJECTION_LIMIT, 256 - (256 % 62))
        self.assertEqual(pytokencage.BASE62_REJECTION_LIMIT, 248)


if __name__ == "__main__":
    unittest.main()
