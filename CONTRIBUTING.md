# Contributing to pytokencage

Thank you for helping improve pytokencage. This is a security library, so correctness and restraint matter more than cleverness.

## Ground rules

- Keep runtime dependencies at zero.
- Support Python 3.9 through 3.13.
- Do not add cryptographic primitives unless a threat-model note and test vectors come with them.
- Never print, log or commit real tokens, peppers, passwords or private keys.
- Use constant-time comparison for secret-derived verifier material.
- Fail closed for malformed stored records, unknown scopes, invalid timestamps and duplicate credential headers.
- Keep CRC32 in its accident-detection role. Never describe it as authentication.

## Development setup

Run tests from the repository root:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

Run the CLI without installing:

```sh
PYTHONPATH=src python3 -m pytokencage generate --prefix acme --key-id
```

Build distributions in an isolated environment:

```sh
python3 -m pip install build
python3 -m build
```

## Patch expectations

- Add regression tests for every behavior change.
- Keep public errors free of secret material.
- Preserve Python 3.9 syntax. Do not use `match` statements or `tomllib`.
- Update README documentation when behavior changes.
- Explain security tradeoffs in the pull request rather than hiding them.

## Security reports

Do not open a public issue for a vulnerability. Follow `SECURITY.md`.
