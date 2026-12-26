# Changelog

## [1.0.0] - 2026-12-26

Initial public release.

- Zero-dependency Go security verification engine across source code (`codeaudit`), dependencies & CI workflows (`depsaudit`), and local-first defensive HTTP checks (`httpcheck`).
- Receipt-hashed Evidence Bundles (`unhack-evidence/v1`) and deterministic proof-of-fix verification (`unhack verify` -> `VERIFIED_FIXED` | `STILL_OPEN` | `REGRESSION`).
- Native stdio JSON-RPC 2.0 MCP server (`unhack mcp`) exposing 5 typed tools.
- Self-contained live sandbox demo (`unhack demo`: 7 open findings -> patch -> 7 `VERIFIED_FIXED` in ~3.7 ms).
- Agent-native plugins and skills for Claude Code, Codex, Cursor, and `skills.sh`, plus SARIF 2.1.0, HTML, JSON, GitHub Action, Dockerfile, and Homebrew tap formula.
