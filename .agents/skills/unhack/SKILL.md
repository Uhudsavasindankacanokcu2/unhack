---
name: unhack
description: Evidence-first defensive security verification and proof-of-fix loop using the unhack CLI/MCP server. Use when auditing local code, dependencies, CI workflows, or local HTTP endpoints and verifying patches before shipping.
---

# unhack — Evidence-First Security Verification

Verify everything you ship. Prove every fix with a receipt.

## Core Loop

1. **Baseline audit:** Run `unhack_audit_code`, `unhack_audit_deps`, or `unhack_check_http` (or CLI `unhack audit --save .unhack-baseline.json .`).
2. **Read verbatim proof:** Inspect every finding's `id`, `rule_id`, `cwe`, `target`, `line`, and `proof` field before changing code. Never guess or suppress without evidence.
3. **Minimal fix:** Apply the smallest targeted patch addressing the root cause.
4. **Re-verify:** Run `unhack_verify_fix` (or `unhack verify --baseline .unhack-baseline.json .`). Do not report a fix complete until verdict is `VERIFIED_FIXED` with `still_open: 0` and `regressions: 0`.

## Guardrails

- HTTP checks refuse non-loopback / non-RFC1918 targets by default. Never pass `--allow-external` unless the user explicitly authorized testing that host.
- Delete temporary `.unhack-baseline.json` files when finished unless the user asks to commit them.
