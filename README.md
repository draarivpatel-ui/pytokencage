# pytokencage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pytokencage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pytokencage)

Zero-dependency Python tools for structured opaque tokens. pytokencage generates prefixed CRC32-checksummed API keys, session tokens and magic-link secrets, hashes them for at-rest storage, rotates server-side peppers without downtime, binds verification to expiry and scopes, extracts HTTP credentials strictly, and redacts secrets in logs.

## Status

This repository is prepared for its first PyPI release. It is versioned as `1.0.0`, but this README does not claim that the package has already been published. After release, installation will be:

```sh
python3 -m pip install pytokencage
```

Until then, run it from a source checkout with `PYTHONPATH=src` or install the checkout in an isolated environment. The launch test suite contains 1013 tests.

## Why opaque tokens

API keys and session tokens should be random, opaque bearer secrets. They should not contain user IDs, permissions, timestamps or signed claims. A service only needs to generate them well, detect accidental corruption before a database lookup, store a verifier instead of the secret, rotate secret-storage keys safely, expire and revoke records, and avoid leaking secrets into logs.

pytokencage implements those pieces with no runtime dependencies and support for Python 3.9 through 3.13.

## Threat model

In scope:

- accidental transcription corruption in copied tokens
- accidental token leakage in application logs and exception reports
- database disclosure of stored token verifiers
- offline guessing resistance appropriate to the entropy of the presented secret
- zero-downtime server-side pepper rotation
- malformed Authorization and API key headers, duplicate credential headers and oversized inputs
- malformed stored hashes that try to force excessive scrypt memory or CPU use

Out of scope:

- protecting a token after the token itself is disclosed
- replacing transport security. Always use TLS
- replacing a database. Expiry, revocation, key id uniqueness, consumption state and audit state must be stored by the caller
- encryption. Tokens are opaque random secrets, not encrypted payloads
- JWT use cases. pytokencage tokens carry no claims
- cryptographic authentication of token contents. CRC32 is only an accident detector, not a MAC
- rate limiting. Use a reverse proxy or application limiter for online guessing attacks
- compromise of the server memory, secret manager, process environment or pepper store

## Token format

A token is ASCII and has one of these shapes:

```text
<prefix>_<body_base62><crc32_6char_base62>
<prefix>_<key_id>_<body_base62><crc32_6char_base62>
```

The prefix is lowercase ASCII, starts with a letter, is 2 through 24 characters long, and may contain digits and single underscores. The key id is exactly 10 base62 characters and always contains at least one uppercase letter. That uppercase requirement makes key id parsing unambiguous even when the prefix itself contains underscores.

The body alphabet is `0-9A-Za-z`. Random body characters are produced from `secrets.token_bytes` with rejection sampling. Bytes 248 through 255 are discarded, so every accepted byte is congruent to exactly four alphabet positions and there is no modulo bias.

The checksum is the standard CRC32 of the ASCII payload `tc1\n<prefix>\n<key_id_or_empty>\n<secret_body>`, encoded as a zero-padded six-character base62 integer. It detects common accidents before any HMAC, scrypt or storage lookup. It is not authentication and must not be treated as a security boundary.

Generation defaults to 32 requested entropy bytes and enforces a floor of 16 bytes. The implementation converts requested bytes to enough base62 characters to carry at least that much entropy. The maximum is 64 requested bytes.

Prefix collision protection rejects prefixes that are exact matches for, or underscore extensions of, several widely recognized third-party token prefix families. This reduces the chance that a secret scanner, support runbook or incident responder mistakes your token for another vendor's credential. The check is not a vendor registry and cannot be exhaustive.

## Quick start

```python
import secrets
from pytokencage import TokenCage

pepper = secrets.token_bytes(32)

cage = TokenCage(
    prefix="acme",
    bytes=32,
    key_id=True,
    pepper=pepper,
    version="v1",
)

generated = cage.generate()
token = generated.token
stored_hash = cage.hash(token)

assert cage.verify(token, stored_hash)
print(generated.redacted)
```

Store only `stored_hash`, not `token`. Send the raw token to the client exactly once over TLS. `TokenCage.hash` and `TokenCage.verify` enforce the token shape bound to the cage. Use the lower-level `hash_token` and `verify_token_hash` functions for opaque secrets that intentionally do not use that shape.

## Generation and inspection

```python
from pytokencage import generate_token_details, inspect_token, is_valid_token_format

details = generate_token_details("acme", bytes=32, key_id=True)
inspection = inspect_token(details.token, prefix="acme", key_id=True)

assert inspection.valid
assert is_valid_token_format(details.token, prefix="acme", key_id=True)
print(inspection.prefix)
print(inspection.key_id)
print(inspection.entropy_bits)
print(inspection.redacted)
```

`inspect_token` never returns the random secret body. It returns frozen metadata, format details, validity, a machine-readable reason code, and a redacted form that copies no characters from the random secret body.

## At-rest hashing

Use peppered HMAC-SHA256 for high-entropy API keys and session tokens. High-entropy tokens do not need a password-stretching KDF because they are not human chosen. HMAC with a server-side pepper keeps offline guessing impractical when the database leaks but the pepper does not.

```python
from pytokencage import hash_token, verify_token_hash

encoded = hash_token(
    token,
    algorithm="hmac-sha256",
    pepper=pepper,
    version="v1",
)

assert verify_token_hash(token, encoded, pepper=pepper)
```

Use scrypt for short human-typed codes and magic-link codes whose entropy is limited:

```python
encoded_code = hash_token(
    "582941",
    algorithm="scrypt",
    scrypt={"n": 16384, "r": 8, "p": 1},
)

assert verify_token_hash("582941", encoded_code)
```

The encoded scrypt form is:

```text
tc1$scrypt$N=16384,r=8,p=1$<salt>$<derived-key>
```

Scrypt parameters have both lower and upper bounds. They are checked while hashing and again when parsing a stored verifier before derivation. A forged verifier cannot use a huge `N`, `r` or `p` value to turn verification into a CPU or memory denial-of-service attack.

Most supported Python builds use `hashlib.scrypt`. Python builds whose crypto library does not expose that function use a pure Python RFC 7914 compatibility implementation. The compatibility path is correct but substantially slower, so prefer a Python build with native scrypt support for high-volume OTP verification.

## Pepper strength

A pepper must be 32 through 256 bytes. Strings must encode as valid UTF-8. `bytearray` and `memoryview` inputs are copied once into immutable bytes before validation and storage, so later caller mutation cannot change a verifier. The validator rejects short, long, low-entropy, mostly repeating, mostly sequential and private-key-shaped material.

Generate peppers with a CSPRNG and store them in a secret manager, not in source control:

```python
import secrets

pepper = secrets.token_bytes(32)
```

Use different peppers for development, staging and production.

## Zero-downtime rotation

```python
from pytokencage import TokenVerifier

verifier = TokenVerifier(
    current_version="v2",
    peppers={
        "v2": current_pepper,
        "v1": retired_pepper,
    },
)

result = verifier.verify_and_rotate(token, stored_hash)
if result.valid and result.needs_rehash:
    assert result.next_hash is not None
```

The stored hash carries the pepper version that created it. Verification uses that version. When a token verifies under a retired pepper, the frozen result contains:

- `valid=True`
- `needs_rehash=True`
- `next_hash` computed with the current pepper
- `key_id` and `prefix` when the presented token uses pytokencage format

Unknown versions still perform one dummy HMAC with the current pepper before returning `unknown-key-version`, so the unknown-version path is not a no-work timing oracle.

Rotation runbook sketch:

```python
# 1. Add the new pepper to the secret manager.
# 2. Deploy a verifier containing current and retired peppers.
# 3. Mark the new version current while keeping the old version accepted.
result = verifier.verify_and_rotate(token, row["token_hash"])

# 4. Only after a valid presentation, atomically replace the old row hash.
if result.valid and result.needs_rehash and result.next_hash is not None:
    # Use a database compare-and-swap or transaction in production.
    store_hash_if_unchanged(row["id"], row["token_hash"], result.next_hash)

# 5. Remove the retired pepper only after every old hash is rehashed or expired.
```

Do not overwrite a stored hash for an unverified request. Enforce key id uniqueness and compare-and-swap behavior in the database where available.

## Scoped and expiring records

```python
from pytokencage import create_token_record, verify_token_record

record = create_token_record(
    token,
    pepper=pepper,
    scopes=["read", "write"],
    ttl_seconds=3600,
)

result = verify_token_record(
    token,
    record,
    pepper=pepper,
    required_scopes=["read"],
)
assert result.valid
```

A record is frozen and schema-checked. Verification checks revocation, creation time, expiry, bounded clock skew, exact required scopes, token format when required, and prefix/key id binding against the presented token. Scope matching is exact. There are no wildcards.

Time inputs accept timezone-aware `datetime` objects, epoch seconds, or strict ISO 8601 strings with an explicit timezone. Naive datetimes are rejected. Stored records use canonical UTC ISO timestamps.

Revocation and consumption are database responsibilities. Mark `revoked_at` in the stored mapping before verification when a key is revoked or a magic-link code is consumed.

## Redaction and safe serialization

```python
import json
from pytokencage import SecretToken, SecretTokenJSONEncoder, redact_token

print(redact_token(token))
wrapped = SecretToken(token)
print(str(wrapped))
print(repr(wrapped))
print(json.dumps({"credential": wrapped}, cls=SecretTokenJSONEncoder))

raw = wrapped.reveal()  # Use only at the trust boundary that needs the secret.
```

`SecretToken` uses `__slots__`, is immutable after construction, redacts `str`, `repr` and formatting, and provides JSON helpers. Copying an instance returns the same immutable wrapper. Pickling is rejected so the raw secret cannot be embedded in an accidental serialized payload. Redaction copies no characters from the random secret body. Redaction is display protection, not encryption.

## HTTP credential extraction

```python
from pytokencage import extract_api_key_header, extract_bearer_token

bearer = extract_bearer_token(request_headers)
api_key = extract_api_key_header(request_headers)
custom = extract_api_key_header(request_headers, name="x-acme-key")
```

Bearer extraction enforces RFC 6750 token68 syntax. Padding is limited to at most two trailing `=` characters. The Bearer scheme is case-insensitive. Inputs may be a raw header value, a mapping, or a WSGI/ASGI-style list of name-value pairs; ASGI byte names and values are accepted when they are ASCII. Duplicate authorization headers, embedded whitespace, control characters, CRLF, NUL, non-ASCII characters and oversized headers are rejected. API key extraction uses the same opaque-token character rules and supports a custom header name.

## CLI

```sh
pytokencage generate --prefix acme --bytes 32 --key-id
pytokencage generate --prefix acme --key-id --json
pytokencage inspect <token> --prefix acme --key-id
pytokencage inspect <token> --json
pytokencage lint-config --config pytokencage.config.json
pytokencage lint-config --config pytokencage.config.json --json
python3 -m pytokencage --version
```

`inspect` prints metadata and a redacted preview. It does not echo the submitted raw token. Generation is the only command that prints a raw token, because generation is its purpose.

`lint-config` checks the path with `os.lstat`, opens the config with `os.open`, `O_NOFOLLOW` and `O_NONBLOCK`, validates the open file with `os.fstat`, accepts only regular files, caps input at 1 MiB, rejects FIFOs, devices, directories and symlinks, neutralizes terminal control characters in errors, and exits with `0` for valid, `1` for invalid content, or `2` for file and operational errors.

A minimal config is:

```json
{
  "prefix": "acme",
  "bytes": 32,
  "key_id": true,
  "max_token_length": 256
}
```

Do not commit live peppers in config files. Use a secret manager.

## API stability

The `tc1` token hash envelope, token shape, checksum payload and record schema are intended to remain stable in the 1.x series. New algorithms or schema versions will use explicit new identifiers rather than changing the meaning of existing values.

## Security reporting

See `SECURITY.md`. Do not open public issues containing live tokens, exploit steps or sensitive logs.

## Contributing

See `CONTRIBUTING.md` and `docs/GOOD_FIRST_ISSUES.md`. Runtime dependencies must remain zero.
