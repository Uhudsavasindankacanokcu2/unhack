<div align="center">

<img src="assets/logo.svg" alt="unhack logo" width="96">

# unhack

**Verify everything you ship. Prove every fix.**

A zero-dependency security verification engine and MCP server for coding agents.<br />
Audit code, dependencies, CI workflows, and local HTTP APIs, emit receipt-hashed evidence, patch, and prove `VERIFIED_FIXED`.

[![GitHub Stars](https://img.shields.io/github/stars/Uhudsavasindankacanokcu2/unhack?style=flat&logo=github)](https://github.com/Uhudsavasindankacanokcu2/unhack/stargazers)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unhack/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unhack/releases)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unhack?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unhack/releases)
[![CI](https://github.com/Uhudsavasindankacanokcu2/unhack/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unhack/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<sub>**English** · [简体中文](docs/readme/README_zh.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Español](docs/readme/README_es.md) · [Deutsch](docs/readme/README_de.md) · [Français](docs/readme/README_fr.md)</sub>

<br />

<img src="assets/demo.svg" alt="unhack demo showing 7 findings verified fixed with SHA-256 receipts in 3.73ms" width="880">

</div>

## Why unhack

Modern coding agents write code faster than humans can security-review it, and most "security reviews" stop at prose guesses instead of verifiable proof.

`unhack` gives both humans and coding agents a deterministic **Evidence -> Patch -> Proof-of-Fix** loop in a single static binary:

1. **Audit** source code (`code`), dependencies & CI workflows (`deps`), and local HTTP APIs (`http`) with verbatim proof snippets.
2. **Seal** findings into a canonical SHA-256 **Evidence Bundle** (`unhack-evidence/v1`).
3. **Patch** the root cause.
4. **Verify** with `unhack verify --baseline <evidence.json>` until the verdict is `VERIFIED_FIXED` (`still_open: 0`, `regressions: 0`).

Zero Docker. Zero cloud account. Zero API keys. Zero external Go dependencies.

## 3-second quickstart

```sh
# Homebrew (macOS & Linux)
brew install Uhudsavasindankacanokcu2/tap/unhack

# Run the self-contained live proof-of-fix demo
unhack demo

# Audit the current repo and save a receipt baseline
unhack audit --save .unhack-baseline.json .

# After patching, prove zero findings remain and zero regressions were introduced
unhack verify --baseline .unhack-baseline.json .
```

**Install script (verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unhack/main/scripts/install.sh | sh
```

**Go:**

```sh
go install github.com/Uhudsavasindankacanokcu2/unhack/cmd/unhack@latest
```

## Agent-native setup (Claude Code, Codex, Cursor, MCP)

`unhack` ships native plugin manifests and an agent skill following the 2026 ecosystem conventions:

- **MCP server** (`mcp.json`): `unhack mcp` exposes 5 typed JSON-RPC 2.0 tools (`unhack_audit_code`, `unhack_audit_deps`, `unhack_check_http`, `unhack_verify_fix`, `unhack_run_demo`).
- **Claude Code:** `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json`
- **Codex CLI:** `.codex-plugin/plugin.json` and `.codex-plugin/mcp.json`
- **Cursor:** `.cursor-plugin/plugin.json`
- **Skills (`skills.sh`):** `.agents/skills/unhack/SKILL.md`

Add `unhack` to any MCP-compatible client:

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

## What it checks

| Engine | Deterministic rules |
| --- | --- |
| `code` | SQL string concatenation (CWE-89), shell exec interpolation & `shell=True` (CWE-78), HTTP-param path joins (CWE-22), TLS skip-verify (CWE-295), hardcoded credentials/private keys (CWE-798), `eval`/`new Function` (CWE-95), CORS wildcard+creds (CWE-942), GitHub Actions script injection (CWE-94), Dockerfile `curl\|sh` & `chmod 777` (CWE-829) |
| `deps` | Suspicious npm lifecycle install scripts (CWE-506), unpinned third-party GitHub Actions (CWE-829), plaintext `http://` dependencies, wildcard/`latest` package versions |
| `http` (local/RFC1918 default) | Missing security headers (`nosniff`, `X-Frame-Options`, `CSP`), CORS arbitrary `Origin` reflection with credentials, cookie missing `HttpOnly`/`SameSite`, exposed `/.env`, `/.git/HEAD`, `/debug/pprof/`, `/server-status`, JWT `alg=none` acceptance, two-credential differential auth check |

## How it compares

| Capability | `unhack` | `semgrep` | `trivy` | `nuclei` |
| --- | :---: | :---: | :---: | :---: |
| Single zero-dependency binary | yes (6.9 MB) | python/ocaml | Go + DB | Go + templates |
| Native stdio MCP server built in | yes | separate | no | no |
| Claude / Codex / Cursor plugin manifests | yes | no | no | no |
| Code + deps + local HTTP in one pass | yes | code | deps/iac | HTTP |
| Receipt-hashed `VERIFIED_FIXED` proof loop | yes | no | no | no |
| Self-contained `unhack demo` (< 5 ms) | yes | no | no | no |

## GitHub Action

```yaml
- uses: Uhudsavasindankacanokcu2/unhack@v1.0.0
  with:
    path: .
    format: sarif
    out: unhack.sarif
    fail-on: high
```

## Safety model

`unhack http` and the `unhack_check_http` MCP tool are strictly defensive and local-first: they refuse non-loopback / non-RFC1918 targets unless `--allow-external` is passed explicitly by the user for an authorized target. See [SECURITY.md](SECURITY.md).

## Related zero-dependency security tools

Install any tool via `brew tap Uhudsavasindankacanokcu2/tap`:

| Tool | Purpose | Stack |
| --- | --- | --- |
| [unhack](https://github.com/Uhudsavasindankacanokcu2/unhack) | Evidence-first security verification & proof-of-fix MCP server | Go (stdlib) |
| [unleak](https://github.com/Uhudsavasindankacanokcu2/unleak) | Local secret, PII, and stdio/HTTP MCP firewall for AI coding agents | Go (stdlib) |
| [unphone](https://github.com/Uhudsavasindankacanokcu2/unphone) | CLI egress monitor, telemetry snitch, and encrypted DoH/DoT DNS sinkhole | Go (stdlib) |
| [reproof](https://github.com/Uhudsavasindankacanokcu2/reproof) | Binary supply-chain diff & hardening verifier for ELF, Mach-O/Fat, PE | Rust (stdlib) |
| [airghost](https://github.com/Uhudsavasindankacanokcu2/airghost) | Zero-root LAN, Tuya IoT, UPnP IGD, and hidden camera scanner | Go (stdlib) |

## Star History

<a href="https://star-history.com/#Uhudsavasindankacanokcu2/unhack&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/unhack&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/unhack&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/unhack&type=Date" />
 </picture>
</a>

## License

[MIT](LICENSE)
