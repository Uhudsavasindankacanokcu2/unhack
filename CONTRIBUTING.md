# Contributing

`unhack` stays intentionally small and strictly zero-dependency (`go.mod` uses the Go standard library only).

## Layout

- `cmd/unhack/` — CLI entry point and subcommand flags
- `internal/goast/` — Go `go/ast` intra-procedural taint and hardening analyzer
- `internal/taint/` — Multi-line JS/TS and Python lexical taint tracker
- `internal/codeaudit/` — Dispatch layer combining AST, taint, secret, and workflow checks
- `internal/depsaudit/` — Lockfile extraction and optional `OSV.dev` batch query
- `internal/httpcheck/` — Loopback/RFC1918 read-only HTTP posture checks
- `internal/attest/` — Ed25519 proof-of-fix attestation signing and verification
- `internal/evidence/` — Canonical `unhack-evidence/v1` bundle and SARIF/HTML renderers
- `internal/mcp/` — Stdio JSON-RPC 2.0 MCP server

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzScanText -fuzztime=5s ./internal/codeaudit
CGO_ENABLED=0 go build -o unhack ./cmd/unhack && ./unhack test
```

Check open issues labeled `good first issue` or `help wanted` for focused places to start. Keep PRs small and include unit tests (both positive and false-positive cases for any new rule).
