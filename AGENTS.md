# AGENTS.md

`unhack` is a zero-dependency Go defensive security verification CLI and MCP server.

## Invariants
- Keep `go.mod` strictly stdlib-only (`go 1.22`, zero external dependencies).
- Keep HTTP checks loopback/RFC1918-only by default; never remove the `--allow-external` guard.
- Run `gofmt -w .`, `go vet ./...`, and `go test -race ./...` before committing.
- Never embed unbroken realistic secret literals in source files, tests, or documentation.
