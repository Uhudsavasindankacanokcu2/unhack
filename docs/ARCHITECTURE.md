# unhack Architecture

`unhack` is a zero-dependency Go binary built around one core invariant: every security claim carries verbatim proof and a canonical SHA-256 receipt so fixes can be verified deterministically.

## Pipeline

```
  source / lockfiles / local HTTP endpoint
                 │
      ┌──────────┼──────────┐
      ▼          ▼          ▼
  goast/taint  depsaudit  httpcheck (RFC1918/loopback default)
  (AST+lex)    (manifests (read-only HTTP checks)
                + OSV)
      └──────────┼──────────┘
                 ▼
       evidence.Bundle (unhack-evidence/v1)
       canonical sorted IDs + ReceiptSHA256
                 │
         [developer or agent patches code]
                 │
                 ▼
       evidence.Verify(baseline, current)
       VERIFIED_FIXED | STILL_OPEN | REGRESSION
                 │
                 ▼
       Ed25519 Attestation (optional, crypto/ed25519)
```

## Analyzers

1. **`internal/goast` (Go compiler AST taint & hardening):**
   Parses non-test `.go` files using `go/parser`, `go/token`, and `go/ast`. Tracks intra-procedural taint per function from `http.Request` sources (`r.URL`, `r.FormValue`, `r.PostFormValue`, `r.PathValue`, `r.Header.Get`, `r.Cookie`, `r.Body`) across assignments, `+`, `fmt.Sprintf`, `strings.Join`, and `filepath.Join`. Clears taint through numeric parsers (`strconv.Atoi`, `strconv.ParseInt`, etc.) and path taint through `filepath.Base` or `filepath.Rel`/`strings.HasPrefix` containment guards. Checks SQL, shell command, path traversal, SSRF, and open-redirect sinks, plus structural checks for `http.Server` / `http.ListenAndServe` missing timeouts, `tls.Config{InsecureSkipVerify: true}`, and `math/rand` inside secret/token/key functions.
2. **`internal/taint` (JS/TS & Python lexical multi-line taint):**
   Strips comments and tracks local variables tainted from HTTP request accessors (`req.query`, `req.params`, `req.body`, `request.args`, `request.form`, `request.json`) across multi-line assignments, string concatenation, template literals, and f-strings into SQL, command, SSRF, and template/DOM XSS sinks.
3. **`internal/depsaudit` (manifest hygiene & optional `OSV.dev` batch query):**
   Inspects `package.json`, `go.mod`, `Cargo.lock`, `package-lock.json`, `requirements.txt`, and `.github/workflows/*.yml`. When `--osv` is passed explicitly, posts a single batched query to `https://api.osv.dev/v1/querybatch`. Offline mode makes zero network calls.
4. **`internal/httpcheck` (local-first defensive posture checks):**
   Refuses non-loopback / non-RFC1918 hosts unless `--allow-external` is set. Performs read-only checks for missing security headers, arbitrary CORS origin reflection with credentials, missing cookie attributes, verified exposed paths (`/.env`, `/.git/HEAD`, `/debug/pprof/`, `/server-status`), JWT `alg=none` acceptance, and two-credential differential auth behavior.
5. **`internal/attest` (Ed25519 proof-of-fix attestation):**
   Uses `crypto/ed25519` to sign and verify `VerificationReport` JSON documents linking a baseline receipt, current receipt, verdict, target, and git commit.

## Boundaries

- Intra-procedural taint does not yet model cross-function helper summaries (see open contributor issues).
- Static findings never execute target project code.
- `unhack mcp` exposes the same deterministic engines over stdio JSON-RPC 2.0.
