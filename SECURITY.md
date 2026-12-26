# Security Policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories instead of opening a public issue:

<https://github.com/Uhudsavasindankacanokcu2/unhack/security/advisories/new>

## Scope

In scope:
- Local-first guard bypasses (`httpcheck` hitting non-private hosts without `--allow-external`)
- Parser panics or resource exhaustion on crafted source files, lockfiles, or HTTP responses
- Command injection or path traversal in CLI/MCP handlers
- Ed25519 attestation signing or verification flaws

## Response

I aim to acknowledge private reports within 72 hours and coordinate a fix before publishing an advisory. Good-faith research against your own local repositories and test servers is welcome.
