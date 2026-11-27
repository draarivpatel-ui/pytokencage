from __future__ import annotations

import unittest

import pytokencage
from pytokencage.headers import extract_api_key_header, extract_bearer_token, valid_token68

TOKEN68_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.-_~+/"


class Token68CharacterMatrixTest(unittest.TestCase):
    pass


def _make_token68_char_test(index, char):
    def test(self):
        token = "a" + char + "z"
        self.assertTrue(valid_token68(token))
        self.assertEqual(extract_bearer_token("Bearer " + token), token)
    return test


for char_index, token_char in enumerate(TOKEN68_CHARS):
    setattr(Token68CharacterMatrixTest, "test_token68_character_%02d" % char_index, _make_token68_char_test(char_index, token_char))


class Token68PaddingMatrixTest(unittest.TestCase):
    pass


def _make_padding_test(index, token, expected):
    def test(self):
        self.assertEqual(valid_token68(token), expected)
        if expected:
            self.assertEqual(extract_bearer_token("Bearer " + token), token)
        else:
            with self.assertRaises(pytokencage.TokenCageError):
                extract_bearer_token("Bearer " + token)
    return test


PADDING_CASES = [
    ("abc", True),
    ("abc=", True),
    ("abc==", True),
    ("abc===", False),
    ("ab=c", False),
    ("a==b", False),
    ("=", False),
    ("==", False),
]
for padding_index, (padding_token, padding_expected) in enumerate(PADDING_CASES):
    setattr(Token68PaddingMatrixTest, "test_padding_case_%02d" % padding_index, _make_padding_test(padding_index, padding_token, padding_expected))


class BearerSchemeMatrixTest(unittest.TestCase):
    pass


def _make_bearer_scheme_test(index, scheme):
    def test(self):
        self.assertEqual(extract_bearer_token(scheme + " abc"), "abc")
    return test


for scheme_index, scheme_value in enumerate(("Bearer", "bearer", "BEARER", "BeArEr", "bEaReR", "BEArer")):
    setattr(BearerSchemeMatrixTest, "test_scheme_case_%02d" % scheme_index, _make_bearer_scheme_test(scheme_index, scheme_value))


class HeaderExtractionTest(unittest.TestCase):
    def test_mapping_lookup_is_case_insensitive(self):
        self.assertEqual(extract_bearer_token({"aUtHoRiZaTiOn": "Bearer abc"}), "abc")

    def test_missing_authorization_returns_none(self):
        self.assertIsNone(extract_bearer_token({}))

    def test_non_bearer_scheme_returns_none(self):
        self.assertIsNone(extract_bearer_token("Basic abc"))
        self.assertIsNone(extract_bearer_token("BearerX abc"))

    def test_multiple_spaces_are_accepted(self):
        self.assertEqual(extract_bearer_token("Bearer   abc"), "abc")

    def test_tab_after_scheme_is_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("Bearer\tabc")

    def test_missing_bearer_token_is_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("Bearer")
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("Bearer ")

    def test_empty_authorization_is_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("")

    def test_embedded_whitespace_is_rejected(self):
        for token in ("ab cd", "ab\tcd", "ab\ncd", "ab\rcd"):
            with self.subTest(token=token):
                with self.assertRaises(pytokencage.TokenCageError):
                    extract_bearer_token("Bearer " + token)

    def test_duplicate_case_variant_headers_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token({"Authorization": "Bearer abc", "authorization": "Bearer abc"})

    def test_multiple_sequence_values_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token(["Bearer abc", "Bearer abc"])

    def test_single_sequence_value_accepted(self):
        self.assertEqual(extract_bearer_token(["Bearer abc"]), "abc")

    def test_mapping_sequence_value_accepted(self):
        self.assertEqual(extract_bearer_token({"Authorization": ["Bearer abc"]}), "abc")

    def test_mapping_multiple_sequence_values_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token({"Authorization": ["Bearer abc", "Bearer def"]})

    def test_wsgi_style_header_pair_list_accepted(self):
        headers = [("server", "test"), ("authorization", "Bearer abc"), ("x-other", "ignored")]
        self.assertEqual(extract_bearer_token(headers), "abc")

    def test_wsgi_style_duplicate_header_pair_list_rejected(self):
        headers = [("authorization", "Bearer abc"), ("Authorization", "Bearer abc")]
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token(headers)

    def test_asgi_style_byte_header_pair_list_accepted(self):
        headers = [(b"server", b"test"), (b"authorization", b"Bearer abc"), (b"x-other", b"ignored")]
        self.assertEqual(extract_bearer_token(headers), "abc")

    def test_asgi_style_duplicate_byte_headers_rejected(self):
        headers = [(b"authorization", b"Bearer abc"), (b"Authorization", b"Bearer abc")]
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token(headers)

    def test_asgi_style_nonascii_byte_value_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token([(b"authorization", b"Bearer abc\xff")])

    def test_mixed_pair_and_raw_sequences_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token([("authorization", "Bearer abc"), "Bearer abc"])

    def test_raw_ascii_bytes_accepted(self):
        self.assertEqual(extract_bearer_token(b"Bearer abc"), "abc")

    def test_api_key_wsgi_and_asgi_pair_lists(self):
        self.assertEqual(extract_api_key_header([("x-api-key", "abc")]), "abc")
        self.assertEqual(extract_api_key_header([(b"x-api-key", b"abc")]), "abc")

    def test_nonstring_header_value_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token({"Authorization": 7})

    def test_max_length_exact_accepted(self):
        token = "a" * 20
        value = "Bearer " + token
        self.assertEqual(extract_bearer_token(value, max_length=len(value)), token)

    def test_oversized_header_rejected(self):
        token = "a" * 20
        value = "Bearer " + token
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            extract_bearer_token(value, max_length=len(value) - 1)
        self.assertEqual(caught.exception.code, pytokencage.ERR_LIMIT_EXCEEDED)

    def test_hundred_kilobyte_header_rejected_before_token_parsing(self):
        value = "Bearer " + "a" * (100 * 1024)
        with self.assertRaises(pytokencage.TokenCageError) as caught:
            extract_bearer_token(value)
        self.assertEqual(caught.exception.code, pytokencage.ERR_LIMIT_EXCEEDED)

    def test_invalid_max_length_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("Bearer abc", max_length=1)

    def test_api_key_mapping_lookup(self):
        self.assertEqual(extract_api_key_header({"X-API-Key": "abc"}), "abc")

    def test_api_key_raw_value(self):
        self.assertEqual(extract_api_key_header("abc=="), "abc==")

    def test_api_key_missing_returns_none(self):
        self.assertIsNone(extract_api_key_header({}))

    def test_api_key_custom_name(self):
        self.assertEqual(extract_api_key_header({"X-Acme-Key": "abc"}, name="x-acme-key"), "abc")

    def test_api_key_whitespace_rejected(self):
        for value in ("ab cd", " ab", "ab ", "ab\tcd"):
            with self.subTest(value=value):
                with self.assertRaises(pytokencage.TokenCageError):
                    extract_api_key_header(value)

    def test_api_key_empty_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_api_key_header("")

    def test_api_key_duplicate_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_api_key_header({"X-API-Key": "abc", "x-api-key": "abc"})

    def test_api_key_oversized_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_api_key_header("a" * 100, max_length=99)


class ControlCharacterMatrixTest(unittest.TestCase):
    pass


def _make_control_test(index, char):
    def test(self):
        with self.assertRaises(pytokencage.TokenCageError):
            extract_bearer_token("Bearer abc" + char)
    return test


CONTROL_CHARS = ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\x7f", "\x80", "é"]
for control_index, control_char in enumerate(CONTROL_CHARS):
    setattr(ControlCharacterMatrixTest, "test_control_character_%02d" % control_index, _make_control_test(control_index, control_char))


class HeaderNameValidationMatrixTest(unittest.TestCase):
    pass


def _make_header_name_test(index, name, expected):
    def test(self):
        if expected:
            self.assertIsNone(extract_api_key_header({}, name=name))
        else:
            with self.assertRaises(pytokencage.TokenCageError):
                extract_api_key_header({}, name=name)
    return test


HEADER_NAME_CASES = [
    ("x-api-key", True), ("X-API-KEY", True), ("a", True), ("x_custom", True), ("x.key", True),
    ("x|key", True), ("x~key", True), ("", False), ("x key", False), ("x:key", False),
    ("x/key", False), ("x\nkey", False), ("é", False), (None, False), (7, False), ("x" * 65, False),
]
for name_index, (name_value, name_expected) in enumerate(HEADER_NAME_CASES):
    setattr(HeaderNameValidationMatrixTest, "test_header_name_%02d" % name_index, _make_header_name_test(name_index, name_value, name_expected))


if __name__ == "__main__":
    unittest.main()
