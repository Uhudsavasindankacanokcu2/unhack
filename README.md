<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="unhack" src="assets/logo-light.svg" width="460">
</picture>

Local-first static analysis, dependency hygiene, and loopback HTTP checks that seal findings into SHA-256 receipts (`unhack-evidence/v1`) and verify fixes with optional Ed25519 attestations. Single Go stdlib binary.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unhack/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unhack/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unhack?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unhack/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unhack/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unhack/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

[Architecture](docs/ARCHITECTURE.md) · [Security advisories](https://github.com/Uhudsavasindankacanokcu2/unhack/security/advisories/new) · [Contributing](CONTRIBUTING.md)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim unhack demo output showing go/ast taint findings verified fixed with Ed25519 attestation" width="880">
</p>

## Why receipts instead of prose

Most automated reviews stop at a list of warnings. `unhack` records canonical sorted finding IDs and a SHA-256 receipt hash before a patch, re-runs the exact same checks after the patch, and exits non-zero unless `still_open == 0` and `regressions == 0`. That loop works identically from a terminal, a pull-request check, or an MCP-connected coding agent.

<p align="center">
  <img src="assets/console.svg" alt="unhack audit, patch, verify, and Ed25519 attestation pipeline" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/unhack
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unhack/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/unhack/cmd/unhack@latest
```

## Typical workflow

```sh
# Self-contained sandbox run (7 seeded flaws -> patch -> VERIFIED_FIXED)
unhack demo

# Save a baseline receipt for the current repo
unhack audit --save .unhack-baseline.json .

# Incremental checks on staged changes or a git ref
unhack code --staged --fail-on high .
unhack code --git-diff origin/main --fail-on high .

# Opt-in lockfile query against api.osv.dev/v1/querybatch
unhack deps --osv .

# Sign and verify a proof-of-fix attestation
unhack keygen --out-dir .unhack
unhack verify --baseline .unhack-baseline.json --sign .unhack/unhack.key --attestation fix.att.json .
unhack verify-attestation --pub .unhack/unhack.pub fix.att.json
```

### Auditable inline suppressions

Findings can be silenced locally with a comment on the same line or the immediately preceding line, provided a non-empty reason (at least 3 characters) is included:

```go
// unhack:ignore ast/go-tls-insecure read-only RFC1918 probe inspects self-signed LAN certs
tlsCfg := &tls.Config{InsecureSkipVerify: true}
```

Bare `// unhack:ignore ast/go-tls-insecure` comments without a reason are rejected so suppressions stay reviewable in code review.

## Analyzers

- **`code`** (`internal/goast`, `internal/taint`, `internal/codeaudit`): two-pass package-level Go `go/parser` + `go/ast` inter-procedural HTTP taint (`SQLi`, `CMDi`, path traversal including `os.OpenFile` and `http.ServeFile`, `SSRF`, open redirect) across same-package source, passthrough, sanitizer (`filepath.Base`), and sink helpers; structural checks for missing `http.Server` header timeouts, `InsecureSkipVerify: true`, `.ParseUnverified(` JWT decoding (CWE-347), and `math/rand` inside key/token generators. Test files (`*_test.go`) are skipped. Non-Go coverage includes multi-line lexical taint for JS/TS and Python, hardcoded secret literals, GitHub Actions script interpolation, and Dockerfile `curl | sh`.
- **`deps`** (`internal/depsaudit`): inspects `package.json` lifecycle scripts, unpinned third-party GitHub Actions, plaintext `http://` dependency URLs, and wildcard versions. Offline by default; `--osv` extracts pinned versions from `go.mod`, `package-lock.json`, `Cargo.lock`, `requirements.txt`, `uv.lock`, and `poetry.lock` and posts one batch query to `api.osv.dev`.
- **`http`** (`internal/httpcheck`): read-only posture checks restricted to loopback and RFC1918 targets unless `--allow-external` is set explicitly. Covers missing security headers, arbitrary CORS reflection with credentials, cookie flags, exposed `/.env`, `/.git/HEAD`, `/debug/pprof/`, `/server-status`, GraphQL schema introspection (`POST /graphql`), unhandled stack-trace disclosure, JWT `alg=none`, and two-credential differential auth.
- **`attest`** (`internal/attest`): `crypto/ed25519` signing and verification for `VerificationReport` JSON.

## MCP & editor manifests

`unhack mcp` speaks stdio JSON-RPC 2.0 and exposes `unhack_audit_code` (including `staged` and `git_diff` arguments), `unhack_audit_deps` (`online_osv`), `unhack_check_http`, `unhack_verify_fix`, and `unhack_run_demo`. Plugin definitions ship in `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, and `.agents/skills/unhack/SKILL.md`.

```json
{
  "mcpServers": {
    "unhack": {
      "command": "unhack",
      "args": ["mcp"]
    }
  }
}
```

## GitHub Action

```yaml
- uses: Uhudsavasindankacanokcu2/unhack@v1.4.0
  with:
    path: .
    format: sarif
    out: unhack.sarif
    fail-on: high
```

## Design notes

`unhack` is not a replacement for full inter-procedural engines like `semgrep` / CodeQL, database-backed scanners like `trivy`, or active template runners like `nuclei`. It fills the narrow local gap where you want one static binary with zero runtime dependencies that checks a PR or agent edit in milliseconds, ties every finding to a hashable receipt, and refuses to call a fix done without re-verifying it. Current limitations are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
