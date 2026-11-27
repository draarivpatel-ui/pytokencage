# Security policy

pytokencage handles bearer secrets and their stored verifiers. Please report vulnerabilities privately and give the maintainer a reasonable opportunity to fix them before public disclosure.

## Reporting

Open a private GitHub security advisory for `draarivpatel-ui/pytokencage` when advisory creation is enabled. If that path is unavailable, open a minimal public issue that says only that you need a private security contact. Do not include a proof of concept, token material, exploit steps or sensitive logs in a public issue.

Include in a private report:

- the affected version and commit
- the impacted API or CLI command
- a minimal reproduction
- the security impact and attacker model
- whether the issue requires a live token, a database leak, a pepper leak or local process access

## Scope

Relevant reports include verifier bypasses, secret leakage through public metadata, weak randomness, modulo bias, incorrect comparison of secret-derived values, unbounded attacker-controlled work, unsafe file handling and incorrect rotation semantics.

CRC32 collision attacks alone are not vulnerabilities. CRC32 is documented as accidental-corruption detection, not authentication. Online guessing without a bypass of normal rate limiting is also out of scope because rate limiting is a deployment responsibility.

## Supported versions

The latest 1.x release receives security fixes. Older releases are fixed only when the maintainer explicitly announces an exception.
