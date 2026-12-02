from __future__ import annotations

import copy
import json
import pickle
import unittest

import helpers
import pytokencage
from pytokencage.config import lint_config_text


class RedactionTest(unittest.TestCase):
    def test_valid_plain_token_redaction_shape(self):
        details = pytokencage.generate_token_details("acme")
        redacted = pytokencage.redact_token(details.token)
        self.assertTrue(redacted.startswith("acme_..."))
        self.assertNotEqual(redacted, details.token)
        self.assertNotIn(details.token, redacted)
        self.assertLessEqual(len(redacted), len(details.token))

    def test_valid_keyed_token_redaction_shape(self):
        details = pytokencage.generate_token_details("tk_live", key_id=True)
        redacted = pytokencage.redact_token(details.token)
        self.assertTrue(redacted.startswith("tk_live_" + details.key_id + "_..."))
        self.assertNotIn(details.token, redacted)

    def test_fixed_plain_token_redaction_copies_no_secret_suffix(self):
        secret = helpers.fixed_secret(43)
        token = helpers.build_token("acme", secret)
        redacted = pytokencage.redact_token(token)
        self.assertEqual(redacted, "acme_...")
        self.assertNotIn(secret[-4:], redacted)

    def test_fixed_keyed_token_redaction_copies_no_secret_suffix(self):
        secret = helpers.fixed_secret(43)
        token = helpers.build_token("tk_live", secret, "AbC1234567")
        redacted = pytokencage.redact_token(token)
        self.assertEqual(redacted, "tk_live_AbC1234567_...")
        self.assertNotIn(secret[-4:], redacted)

    def test_mask_is_redact_alias(self):
        details = pytokencage.generate_token_details("acme")
        self.assertEqual(pytokencage.mask_token(details.token), pytokencage.redact_token(details.token))

    def test_invalid_token_is_fully_redacted(self):
        self.assertEqual(pytokencage.redact_token("not-a-token"), "[REDACTED]")

    def test_checksum_invalid_token_is_fully_redacted(self):
        details = pytokencage.generate_token_details("acme")
        bad = details.token[:-1] + ("0" if details.token[-1] != "0" else "1")
        self.assertEqual(pytokencage.redact_token(bad), "[REDACTED]")

    def test_non_string_is_fully_redacted(self):
        self.assertEqual(pytokencage.redact_token(None), "[REDACTED]")

    def test_inspection_redacted_matches_redact_token(self):
        details = pytokencage.generate_token_details("acme", key_id=True)
        self.assertEqual(pytokencage.inspect_token(details.token).redacted, pytokencage.redact_token(details.token))

    def test_redaction_does_not_expose_more_than_four_secret_chars(self):
        details = pytokencage.generate_token_details("acme")
        redacted = pytokencage.redact_token(details.token)
        body = details.token.rsplit("_", 1)[1]
        secret = body[:-6]
        for length in range(5, min(12, len(secret)) + 1):
            for start in range(0, len(secret) - length + 1, 7):
                self.assertNotIn(secret[start : start + length], redacted)


class SecretTokenTest(unittest.TestCase):
    def setUp(self):
        self.details = pytokencage.generate_token_details("acme", key_id=True)
        self.wrapped = pytokencage.SecretToken(self.details.token)

    def test_reveal_returns_raw_at_trust_boundary(self):
        self.assertEqual(self.wrapped.reveal(), self.details.token)

    def test_str_redacts(self):
        self.assertEqual(str(self.wrapped), self.details.redacted)
        self.assertNotIn(self.details.token, str(self.wrapped))

    def test_repr_redacts(self):
        rendered = repr(self.wrapped)
        self.assertIn(self.details.redacted, rendered)
        self.assertNotIn(self.details.token, rendered)

    def test_format_redacts(self):
        formatted = "credential {}".format(self.wrapped)
        self.assertNotIn(self.details.token, formatted)
        self.assertIn(self.details.redacted, formatted)

    def test_format_with_spec_redacts(self):
        formatted = format(self.wrapped, ">40")
        self.assertNotIn(self.details.token, formatted)
        self.assertIn(self.details.redacted.strip(), formatted.strip())

    def test_to_json_redacts(self):
        self.assertEqual(self.wrapped.to_json(), self.details.redacted)

    def test_immutable_attribute_write(self):
        with self.assertRaises(AttributeError):
            self.wrapped.other = "x"

    def test_immutable_token_write(self):
        with self.assertRaises(AttributeError):
            self.wrapped._token = "x"

    def test_immutable_attribute_delete(self):
        with self.assertRaises(AttributeError):
            del self.wrapped._token

    def test_copy_returns_same_immutable_wrapper(self):
        self.assertIs(copy.copy(self.wrapped), self.wrapped)

    def test_deepcopy_returns_same_immutable_wrapper(self):
        self.assertIs(copy.deepcopy(self.wrapped), self.wrapped)

    def test_pickle_is_rejected_instead_of_serializing_secret(self):
        with self.assertRaises(TypeError):
            pickle.dumps(self.wrapped)

    def test_slots_prevent_ad_hoc_dict(self):
        self.assertFalse(hasattr(self.wrapped, "__dict__"))

    def test_empty_token_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.SecretToken("")

    def test_oversized_token_rejected(self):
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.SecretToken("x" * 4097)

    def test_json_encoder_redacts(self):
        encoded = json.dumps({"credential": self.wrapped}, cls=pytokencage.SecretTokenJSONEncoder)
        self.assertNotIn(self.details.token, encoded)
        self.assertIn(self.details.redacted, encoded)

    def test_json_default_redacts(self):
        encoded = json.dumps({"credential": self.wrapped}, default=pytokencage.token_json_default)
        self.assertNotIn(self.details.token, encoded)

    def test_json_default_serializes_inspection_without_secret(self):
        inspection = pytokencage.inspect_token(self.details.token)
        encoded = json.dumps({"inspection": inspection}, default=pytokencage.token_json_default)
        self.assertNotIn(self.details.token, encoded)
        self.assertIn('"valid": true', encoded)

    def test_json_default_serializes_generation_without_raw_token(self):
        encoded = json.dumps({"generated": self.details}, default=pytokencage.token_json_default)
        self.assertNotIn(self.details.token, encoded)
        self.assertNotIn('"token"', encoded)

    def test_json_encoder_unknown_type_still_raises(self):
        with self.assertRaises(TypeError):
            json.dumps({"value": object()}, cls=pytokencage.SecretTokenJSONEncoder)

    def test_inspection_serializers_never_contain_fixed_secret(self):
        secret = helpers.fixed_secret(43)
        token = helpers.build_token("acme", secret)
        inspection = pytokencage.inspect_token(token)
        rendered = [inspection.to_json(), json.dumps(inspection.to_dict()), repr(inspection), str(inspection)]
        for output in rendered:
            self.assertNotIn(secret, output)
            self.assertNotIn(token, output)
            self.assertNotIn(secret[-8:], output)

    def test_config_lint_serializers_never_contain_secret_values(self):
        secret_value = "unittestsecretmaterial123456789"
        result = lint_config_text('{"pepper":"' + secret_value + '","version":1}')
        rendered = result.to_json() + "\n" + json.dumps(result.to_dict())
        for issue in result.errors:
            rendered += "\n" + issue.field + "\n" + issue.code + "\n" + issue.reason
        self.assertFalse(result.valid)
        self.assertNotIn(secret_value, rendered)


if __name__ == "__main__":
    unittest.main()
