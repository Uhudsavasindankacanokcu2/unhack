# Changelog

## 1.4.0 - 2026-12-26

- Expanded `depsaudit.ExtractPackages` (`--osv`) to parse `pnpm-lock.yaml` (v6/v9), `yarn.lock` (classic & Berry), Ruby `Gemfile.lock` (`RubyGems`), and PHP `composer.lock` (`Packagist`) — covering 10 lockfile formats with zero external dependencies.
- Added explicit least-privilege `permissions: contents: read` in `.github/workflows/ci.yml`.

## 1.3.0 - 2026-12-26

- Added two-pass package-level inter-procedural Go AST taint summaries (`internal/goast.AnalyzePackageFiles`) tracking source helpers, passthrough helpers, path-cleaning helpers, and sink wrappers across `.go` files in the same directory.
- Added `uv.lock` and `poetry.lock` Python lockfile extractors (skipping virtual/editable root entries) for `--osv`.
- Added read-only GraphQL introspection (`http/graphql-introspection-enabled`) and unhandled runtime stack-trace disclosure (`http/stacktrace-disclosure`) checks to `internal/httpcheck`.

## 1.2.0 - 2026-12-26

- Added inline auditable suppressions (`// unhack:ignore <rule-id> <reason>` and `# unhack:ignore <rule-id> <reason>`). Bare ignores without a reason of at least 3 characters are rejected.
- Added `ast/go-jwt-unverified` (CWE-347) to catch JWT `.ParseUnverified(...)` calls and extended Go path-traversal sinks to cover `os.OpenFile` alongside `http.ServeFile`.
- Added `--staged` and `--git-diff <ref>` incremental filtering to `audit`, `code`, and the `unhack_audit_code` MCP tool.
- Added `./unhack code --fail-on high .` dogfood check and `workflow_dispatch` trigger in CI.

## 1.1.0 - 2026-12-26

- Added `internal/goast` using `go/parser` + `go/ast` for intra-procedural HTTP taint analysis (`SQLi`, `CMDi`, path traversal, SSRF, open redirect) with `strconv` / `filepath.Base` / `HasPrefix` sanitizer tracking, missing `http.Server` timeouts, `InsecureSkipVerify: true`, and `math/rand` inside secret/token functions. Skips `*_test.go`.
- Added `internal/taint` multi-line lexical taint tracker for JS/TS and Python across assignments, concatenation, template literals, and f-strings.
- Added lockfile extraction (`go.mod`, `package-lock.json`, `Cargo.lock`, `requirements.txt`) with opt-in `--osv` batch queries to `api.osv.dev/v1/querybatch`.
- Added Ed25519 proof-of-fix attestations (`unhack keygen`, `unhack verify --sign`, `unhack verify-attestation --pub`) using `crypto/ed25519`.
- Removed thin translated README stubs and added `docs/ARCHITECTURE.md`.

## 1.0.0 - 2026-12-26

Initial public release.

- Static code, dependency/workflow, and local-first RFC1918 HTTP posture checks in a zero-dependency Go binary.
- Receipt-hashed `unhack-evidence/v1` bundles and `unhack verify` (`VERIFIED_FIXED` | `STILL_OPEN` | `REGRESSION`).
- Stdio JSON-RPC 2.0 MCP server (`unhack mcp`) exposing 5 typed tools.
- Self-contained sandbox `unhack demo` and SARIF 2.1.0, HTML, JSON, GitHub Action, Dockerfile, and Homebrew formula support.
