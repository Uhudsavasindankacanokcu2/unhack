# Changelog

## [1.1.0] - 2026-12-26

- **Go compiler-AST taint engine (`internal/goast`):** uses `go/parser` + `go/ast` for intra-procedural HTTP taint tracking (`SQLi`, `CMDi`, `path traversal`, `SSRF`, `open redirect`) with `strconv` / `filepath.Base` / `HasPrefix` sanitizer modeling, plus structural checks for missing `http.Server` header timeouts, `InsecureSkipVerify: true`, and `math/rand` in secret/token functions. Skips `*_test.go` to eliminate mock noise.
- **JS/TS & Python lexical multi-line taint (`internal/taint`):** tracks tainted request inputs across assignments, concatenation, template literals, and f-strings into SQL, command, SSRF, and XSS sinks.
- **Lockfile extractor & optional `OSV.dev` batch query (`--osv`):** parses `go.mod`, `package-lock.json`, `Cargo.lock`, and `requirements.txt` and queries `api.osv.dev/v1/querybatch` only when explicitly requested.
- **Ed25519 proof-of-fix attestations (`internal/attest`):** adds `unhack keygen`, `unhack verify --sign <key>`, and `unhack verify-attestation --pub <pub>` using `crypto/ed25519`.
- **Dogfooded & hardened:** removed thin translated README stubs in favor of `docs/ARCHITECTURE.md`; verified `unhack code` catches real `ReadHeaderTimeout` omissions across sibling Go tools.

## [1.0.0] - 2026-12-26

Initial public release.

- Zero-dependency Go security verification engine across source code (`codeaudit`), dependencies & CI workflows (`depsaudit`), and local-first defensive HTTP checks (`httpcheck`).
- Receipt-hashed Evidence Bundles (`unhack-evidence/v1`) and deterministic proof-of-fix verification (`unhack verify` -> `VERIFIED_FIXED` | `STILL_OPEN` | `REGRESSION`).
- Native stdio JSON-RPC 2.0 MCP server (`unhack mcp`) exposing 5 typed tools.
- Self-contained live sandbox demo (`unhack demo`: 7 open findings -> patch -> 7 `VERIFIED_FIXED` in ~3.7 ms).
- Agent-native plugins and skills for Claude Code, Codex, Cursor, and `skills.sh`, plus SARIF 2.1.0, HTML, JSON, GitHub Action, Dockerfile, and Homebrew tap formula.
