# Good first issues

These ten starter specifications are deliberately small and reviewable. Each patch still needs tests and documentation when behavior changes.

1. **CLI help snapshots.** Add unittest coverage that every CLI help text names the correct exit behavior and confirms that `inspect` help says raw tokens are never echoed.

2. **Config warning surface.** Add a lint-config warning when `allow_vendor_like_prefix` is true, even for a non-vendor prefix, because the opt in weakens collision protection.

3. **Header name parity tests.** Add a generated matrix of every RFC token character in a custom API key header name and verify valid names are accepted while whitespace and separators are rejected.

4. **ISO timestamp edge vectors.** Add tests for leap years, leap-day rejection in non-leap years, fractional seconds of one through six digits, and timezone conversion to UTC.

5. **Rotation documentation example.** Add a small SQLite-free runbook example showing compare-and-swap state transitions without depending on a database package.

6. **Redaction fuzz corpus.** Add generated malformed-token cases covering every ASCII control character and confirm redaction never returns input substrings longer than four characters.

7. **Packaging metadata test.** Extend distribution tests to assert the wheel includes the license file metadata and contains no `tests` package or bytecode.

8. **scrypt PHC strictness.** Add malformed encoded-hash cases for leading-zero parameters, missing fields, noncanonical base64url and maximum boundary values. These cases must return before derivation.

9. **Scope documentation.** Add examples showing exact scope behavior, duplicate normalization, no wildcard semantics and failure when any required scope is absent.

10. **Type checking smoke test.** Add a tiny typed consumer fixture and CI guidance for running a standard type checker in a contributor's own environment without adding a runtime dependency.
