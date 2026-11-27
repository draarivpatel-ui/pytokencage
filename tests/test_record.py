from __future__ import annotations

import dataclasses
import json
import unittest
from datetime import datetime, timezone

import helpers
import pytokencage
from pytokencage.records import RECORD_KEYS, iso_from_datetime, parse_iso_time


def make_token_and_record(scopes=("read", "write")):
    pepper = helpers.strong_pepper()
    details = pytokencage.generate_token_details("acme", key_id=True)
    record = pytokencage.create_token_record(
        details.token,
        pepper=pepper,
        scopes=list(scopes),
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
    )
    return pepper, details, record


class RecordLifecycleTest(unittest.TestCase):
    def test_create_and_verify_hmac_record(self):
        pepper, details, record = make_token_and_record()
        result = pytokencage.verify_token_record(
            details.token,
            record,
            pepper=pepper,
            required_scopes=["read"],
            now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc),
        )
        self.assertTrue(result.valid)
        self.assertEqual(result.code, "ok")
        self.assertEqual(result.prefix, "acme")
        self.assertEqual(result.key_id, details.key_id)
        self.assertIs(result.record is not None, True)

    def test_record_is_frozen(self):
        _pepper, _details, record = make_token_and_record()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            record.revoked_at = record.created_at

    def test_record_scopes_are_tuple_and_deduplicated(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        record = pytokencage.create_token_record(details.token, pepper=pepper, scopes=["read", "read", "write"])
        self.assertEqual(record.scopes, ("read", "write"))

    def test_record_json_round_trip_mapping(self):
        pepper, details, record = make_token_and_record()
        loaded = json.loads(record.to_json())
        self.assertEqual(set(loaded), RECORD_KEYS)
        result = pytokencage.verify_token_record(
            details.token,
            loaded,
            pepper=pepper,
            required_scopes=["write"],
            now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc),
        )
        self.assertTrue(result.valid)

    def test_epoch_time_inputs(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        record = pytokencage.create_token_record(details.token, pepper=pepper, created_at=1767225600, ttl_seconds=60)
        self.assertTrue(record.created_at.startswith("2026-01-01T00:00:00"))
        result = pytokencage.verify_token_record(details.token, record, pepper=pepper, now=1767225630)
        self.assertTrue(result.valid)

    def test_offset_iso_input_is_normalized_to_utc(self):
        self.assertEqual(parse_iso_time("2026-01-01T02:30:00+02:00"), datetime(2026, 1, 1, 0, 30, tzinfo=timezone.utc))

    def test_naive_datetime_rejected(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(details.token, pepper=pepper, created_at=datetime(2026, 1, 1))

    def test_iso_from_datetime_rejects_naive_datetime(self):
        with self.assertRaises(pytokencage.TokenCageError):
            iso_from_datetime(datetime(2026, 1, 1))

    def test_iso_from_datetime_rejects_non_datetime(self):
        with self.assertRaises(pytokencage.TokenCageError):
            iso_from_datetime("2026-01-01T00:00:00Z")

    def test_boolean_time_inputs_rejected(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(details.token, pepper=pepper, created_at=True)
        record = pytokencage.create_token_record(details.token, pepper=pepper)
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.verify_token_record(details.token, record, pepper=pepper, now=False)

    def test_nonfinite_time_inputs_rejected(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                with self.assertRaises(pytokencage.TokenCageError):
                    pytokencage.create_token_record(details.token, pepper=pepper, created_at=value)

    def test_created_in_future_rejected(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(
                details.token,
                pepper=pepper,
                created_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
                now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )

    def test_expiry_must_follow_creation(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(
                details.token,
                pepper=pepper,
                created_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
                expires_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            )

    def test_expiry_and_ttl_conflict(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(
                details.token,
                pepper=pepper,
                expires_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
                ttl_seconds=60,
            )

    def test_ttl_alias_conflict(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.create_token_record(details.token, pepper=pepper, ttl=60, ttl_seconds=60)

    def test_expired_record_fails_before_hash_match_success(self):
        pepper, details, record = make_token_and_record()
        result = pytokencage.verify_token_record(
            details.token,
            record,
            pepper=pepper,
            now=datetime(2026, 1, 2, tzinfo=timezone.utc),
        )
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "expired")

    def test_expiry_clock_skew_bound(self):
        pepper, details, record = make_token_and_record()
        just_inside = datetime(2026, 1, 2, 0, 4, 59, tzinfo=timezone.utc)
        just_outside = datetime(2026, 1, 2, 0, 5, 0, tzinfo=timezone.utc)
        inside = pytokencage.verify_token_record(details.token, record, pepper=pepper, now=just_inside, clock_skew_seconds=300)
        outside = pytokencage.verify_token_record(details.token, record, pepper=pepper, now=just_outside, clock_skew_seconds=300)
        self.assertTrue(inside.valid)
        self.assertEqual(outside.code, "expired")

    def test_clock_skew_above_bound_rejected(self):
        pepper, details, record = make_token_and_record()
        with self.assertRaises(pytokencage.TokenCageError):
            pytokencage.verify_token_record(details.token, record, pepper=pepper, clock_skew_seconds=301)

    def test_not_yet_valid_record(self):
        pepper, details, record = make_token_and_record()
        result = pytokencage.verify_token_record(
            details.token,
            record,
            pepper=pepper,
            now=datetime(2025, 12, 31, 23, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(result.code, "not-yet-valid")

    def test_revoked_record(self):
        pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["revoked_at"] = record.created_at
        result = pytokencage.verify_token_record(details.token, data, pepper=pepper, now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(result.code, "revoked")

    def test_future_last_used_is_invalid_record(self):
        pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["last_used_at"] = "2026-01-03T00:00:00.000000Z"
        result = pytokencage.verify_token_record(details.token, data, pepper=pepper, now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
        self.assertEqual(result.code, "invalid-record")

    def test_wrong_token_hash_mismatch(self):
        pepper, details, record = make_token_and_record()
        other = pytokencage.generate_token_details("acme", key_id=True)
        result = pytokencage.verify_token_record(other.token, record, pepper=pepper, now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "hash-mismatch")

    def test_prefix_binding_rejects_otherwise_valid_token(self):
        pepper = helpers.strong_pepper()
        first = pytokencage.generate_token_details("acme", key_id=True)
        second = pytokencage.generate_token_details("other", key_id=True)
        record = pytokencage.create_token_record(first.token, pepper=pepper)
        result = pytokencage.verify_token_record(second.token, record, pepper=pepper)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "hash-mismatch")

    def test_key_id_binding_rejects_otherwise_valid_token(self):
        pepper = helpers.strong_pepper()
        first = pytokencage.generate_token_details("acme", key_id=True)
        second = pytokencage.generate_token_details("acme", key_id=True)
        record = pytokencage.create_token_record(first.token, pepper=pepper)
        result = pytokencage.verify_token_record(second.token, record, pepper=pepper)
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "hash-mismatch")

    def test_invalid_format_rejected_before_hashing_lookup(self):
        pepper, _details, record = make_token_and_record()
        result = pytokencage.verify_token_record(
            "not-a-token", record, pepper=pepper, now=datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
        )
        self.assertEqual(result.code, "invalid-format")

    def test_opaque_secret_allowed_when_format_not_required(self):
        pepper = helpers.strong_pepper()
        token = "opaque secret with spaces"
        record = pytokencage.create_token_record(token, pepper=pepper, require_format=False)
        result = pytokencage.verify_token_record(token, record, pepper=pepper, require_format=False)
        self.assertTrue(result.valid)
        self.assertIsNone(record.prefix)
        self.assertIsNone(record.key_id)

    def test_rotation_record_needs_rehash(self):
        old_pepper = helpers.strong_pepper()
        current_pepper = helpers.strong_pepper(1)
        details = pytokencage.generate_token_details("acme", key_id=True)
        record = pytokencage.create_token_record(details.token, pepper=old_pepper, version="v1")
        result = pytokencage.verify_token_record(
            details.token,
            record,
            peppers={"v2": current_pepper, "v1": old_pepper},
            current_version="v2",
        )
        self.assertTrue(result.valid)
        self.assertTrue(result.needs_rehash)
        self.assertIsNotNone(result.next_hash)


class ScopeMatrixTest(unittest.TestCase):
    pass


def _make_scope_test(index, held, required, expected):
    def test(self):
        self.assertEqual(pytokencage.has_scopes(held, required), expected)
    return test


SCOPE_CASES = [
    (["read"], ["read"], True),
    (["read", "write"], ["read"], True),
    (["read"], ["write"], False),
    (["*"], ["read"], False),
    (["read"], [], True),
    ([], [], True),
    ([], ["read"], False),
    (["read"], ["read", "write"], False),
    (["read", "read"], ["read"], True),
    (["READ"], ["read"], False),
    (["read"], ["READ"], False),
    (["read"], [None], False),
    ([None], [], False),
    ("read", ["read"], False),
    (["read"], "read", False),
]
for scope_index, (held, required, expected) in enumerate(SCOPE_CASES):
    setattr(ScopeMatrixTest, "test_scope_case_%02d" % scope_index, _make_scope_test(scope_index, held, required, expected))


class ScopeValidationMatrixTest(unittest.TestCase):
    pass


def _make_scope_validation_test(index, scope, expected):
    def test(self):
        pepper = helpers.strong_pepper()
        details = pytokencage.generate_token_details("acme")
        if expected:
            record = pytokencage.create_token_record(details.token, pepper=pepper, scopes=[scope])
            self.assertEqual(record.scopes, (scope,))
        else:
            with self.assertRaises(pytokencage.TokenCageError):
                pytokencage.create_token_record(details.token, pepper=pepper, scopes=[scope])
    return test


SCOPE_VALIDATION_CASES = [
    ("read", True), ("read:write", True), ("a.b-c_d", True), ("0", True), ("z" * 64, True),
    ("", False), ("Read", False), (" read", False), ("read ", False), ("read*", False),
    ("read/write", False), ("read\n", False), (None, False), (7, False), ("z" * 65, False),
]
for scope_validation_index, (scope_value, scope_expected) in enumerate(SCOPE_VALIDATION_CASES):
    setattr(
        ScopeValidationMatrixTest,
        "test_scope_validation_%02d" % scope_validation_index,
        _make_scope_validation_test(scope_validation_index, scope_value, scope_expected),
    )


class IsoTimeMatrixTest(unittest.TestCase):
    pass


def _make_iso_test(index, value, expected):
    def test(self):
        self.assertEqual(parse_iso_time(value) is not None, expected)
    return test


ISO_CASES = [
    ("2026-01-01T00:00:00Z", True),
    ("2026-01-01T00:00:00.1Z", True),
    ("2026-01-01T00:00:00.123456Z", True),
    ("2026-01-01T00:00:00+05:30", True),
    ("2026-01-01T00:00:00-05:30", True),
    ("2024-02-29T00:00:00Z", True),
    ("2026-02-29T00:00:00Z", False),
    ("2026-01-01T00:00:00.1234567Z", False),
    ("2026-01-01T00:00:00", False),
    ("2026-01-01 00:00:00Z", False),
    ("2026-01-01t00:00:00z", False),
    ("2026-13-01T00:00:00Z", False),
    ("2026-01-32T00:00:00Z", False),
    ("2026-01-01T24:00:00Z", False),
    ("2026-01-01T00:60:00Z", False),
    ("2026-01-01T00:00:60Z", False),
    ("2026-01-01T00:00:00+24:00", False),
    ("1969-12-31T23:59:59Z", False),
    ("2101-01-01T00:00:00Z", False),
    (None, False),
]
for iso_index, (iso_value, iso_expected) in enumerate(ISO_CASES):
    setattr(IsoTimeMatrixTest, "test_iso_case_%02d" % iso_index, _make_iso_test(iso_index, iso_value, iso_expected))


class MissingRecordFieldMatrixTest(unittest.TestCase):
    pass


def _make_missing_field_test(field):
    def test(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data.pop(field)
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertFalse(result.valid)
        self.assertEqual(result.code, "invalid-record")
    return test


for missing_field in sorted(RECORD_KEYS):
    setattr(MissingRecordFieldMatrixTest, "test_missing_field_" + missing_field, _make_missing_field_test(missing_field))


class StoredRecordValidationTest(unittest.TestCase):
    def test_unknown_field_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["extra"] = True
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_wrong_record_type_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["type"] = "other-record"
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")


    def test_boolean_schema_version_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["version"] = True
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_float_schema_version_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["version"] = 1.0
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_malformed_record_hash_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["hash"] = "not-a-hash"
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_key_id_without_prefix_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["prefix"] = None
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_revoked_before_created_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["revoked_at"] = "2025-12-31T00:00:00.000000Z"
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_last_used_before_created_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["last_used_at"] = "2025-12-31T00:00:00.000000Z"
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_expiry_not_after_creation_rejected(self):
        _pepper, details, record = make_token_and_record()
        data = record.to_dict()
        data["expires_at"] = data["created_at"]
        result = pytokencage.verify_token_record(details.token, data, pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_non_mapping_record_rejected(self):
        result = pytokencage.verify_token_record("x" * 32, "record", pepper=helpers.strong_pepper())
        self.assertEqual(result.code, "invalid-record")

    def test_iso_canonical_output_is_utc_zulu(self):
        value = datetime(2026, 1, 1, 1, 2, 3, 456789, tzinfo=timezone.utc)
        self.assertEqual(iso_from_datetime(value), "2026-01-01T01:02:03.456789Z")


if __name__ == "__main__":
    unittest.main()
