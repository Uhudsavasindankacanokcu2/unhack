# Contributing

Pull requests are welcome. Please keep these constraints intact:

1. Zero external dependencies in `go.mod` (Go standard library only).
2. Strictly defensive local-first defaults (`--allow-external` guard stays on).
3. Include unit tests for every new rule or MCP tool, and run `gofmt -w .`, `go vet ./...`, and `go test -race ./...`.
