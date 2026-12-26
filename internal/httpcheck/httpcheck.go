package httpcheck

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

// Options configures defensive HTTP/API posture checks.
type Options struct {
	AllowExternal bool
	AuthHeader    string
	TokenA        string
	TokenB        string
	Timeout       time.Duration
}

var dotenvLineRe = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=[^\s]{3,}`)

// Check runs deterministic read-only HTTP security checks against targetURL.
// By default it strictly refuses non-loopback/non-RFC1918 hosts.
func Check(targetURL string, opts Options) ([]evidence.Finding, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q", targetURL)
	}
	if !opts.AllowExternal && !isLocalOrPrivate(u.Hostname()) {
		return nil, errors.New("refusing non-local target (only loopback/RFC1918 allowed by default; pass --allow-external for authorized hosts)")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 4 * time.Second
	}

	client := &http.Client{
		Timeout: opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	var findings []evidence.Finding
	base := strings.TrimRight(u.Scheme+"://"+u.Host, "/")

	// 1. Baseline GET for security headers, cookies, and CORS origin reflection.
	req, _ := http.NewRequest(http.MethodGet, targetURL, nil)
	req.Header.Set("Origin", "https://untrusted.example")
	if opts.AuthHeader != "" {
		req.Header.Set("Authorization", opts.AuthHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	baseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	// Baseline stack-trace / unhandled runtime traceback disclosure check.
	baseStr := string(baseBody)
	if strings.Contains(baseStr, "Traceback (most recent call last):") ||
		(strings.Contains(baseStr, "goroutine 1 [running]:") && !strings.Contains(targetURL, "/debug/pprof")) {
		findings = append(findings, evidence.Finding{
			RuleID:   "http/stacktrace-disclosure",
			Engine:   "http",
			Severity: "medium",
			CWE:      "CWE-209",
			Title:    "HTTP response leaks unhandled runtime stack trace",
			Target:   targetURL,
			Proof:    "GET " + targetURL + " returned runtime traceback markers in response body",
			FixHint:  "Return generic error payloads to clients and send stack traces only to structured server logs.",
		})
	}

	// Missing security headers.
	var missing []string
	if !strings.EqualFold(resp.Header.Get("X-Content-Type-Options"), "nosniff") {
		missing = append(missing, "X-Content-Type-Options")
	}
	if resp.Header.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(resp.Header.Get("Content-Security-Policy")), "frame-ancestors") {
		missing = append(missing, "X-Frame-Options")
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if len(missing) > 0 {
		proof := "GET " + targetURL + " missing headers: " + strings.Join(missing, ", ")
		findings = append(findings, evidence.Finding{
			RuleID:   "http/missing-security-headers",
			Engine:   "http",
			Severity: "medium",
			CWE:      "CWE-693",
			Title:    "Missing baseline HTTP security headers",
			Target:   targetURL,
			Proof:    proof,
			FixHint:  "Set X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Content-Security-Policy.",
		})
	}

	// CORS arbitrary origin reflection with credentials.
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao == "https://untrusted.example" && strings.EqualFold(acac, "true") {
		proof := fmt.Sprintf("Origin: https://untrusted.example -> ACAO: %s, ACAC: %s", acao, acac)
		findings = append(findings, evidence.Finding{
			RuleID:   "http/cors-arbitrary-origin-creds",
			Engine:   "http",
			Severity: "critical",
			CWE:      "CWE-942",
			Title:    "CORS reflects arbitrary Origin with Access-Control-Allow-Credentials: true",
			Target:   targetURL,
			Proof:    proof,
			FixHint:  "Validate Origin against a strict allowlist before echoing Access-Control-Allow-Origin.",
		})
	}

	// Cookie flags.
	for _, sc := range resp.Header.Values("Set-Cookie") {
		low := strings.ToLower(sc)
		if !strings.Contains(low, "httponly") || !strings.Contains(low, "samesite") {
			name := sc
			if idx := strings.IndexByte(sc, '='); idx > 0 {
				name = sc[:idx]
			}
			findings = append(findings, evidence.Finding{
				RuleID:   "http/cookie-missing-flags",
				Engine:   "http",
				Severity: "medium",
				CWE:      "CWE-614",
				Title:    "Set-Cookie missing HttpOnly or SameSite attribute",
				Target:   targetURL,
				Proof:    fmt.Sprintf("Set-Cookie for %q lacks HttpOnly/SameSite", name),
				FixHint:  "Add HttpOnly, SameSite=Lax (or Strict), and Secure on HTTPS cookies.",
			})
		}
	}

	// 2. Exposed sensitive local paths (verified content, ignoring soft-404 HTML).
	probes := []struct {
		path string
		sev  string
		desc string
		hit  func(status int, body string) bool
	}{
		{
			path: "/.env",
			sev:  "critical",
			desc: "Environment file (/.env) exposed over HTTP",
			hit: func(status int, body string) bool {
				return status == 200 && !looksLikeHTML(body) && dotenvLineRe.MatchString(body)
			},
		},
		{
			path: "/.git/HEAD",
			sev:  "critical",
			desc: "Git metadata (/.git/HEAD) exposed over HTTP",
			hit: func(status int, body string) bool {
				return status == 200 && strings.HasPrefix(strings.TrimSpace(body), "ref: refs/")
			},
		},
		{
			path: "/debug/pprof/",
			sev:  "high",
			desc: "Go pprof profiling endpoint exposed without auth",
			hit: func(status int, body string) bool {
				return status == 200 && strings.Contains(body, "goroutine") && strings.Contains(body, "heap")
			},
		},
		{
			path: "/server-status",
			sev:  "medium",
			desc: "Apache server-status page exposed",
			hit: func(status int, body string) bool {
				return status == 200 && strings.Contains(body, "Apache Server Status")
			},
		},
	}
	for _, p := range probes {
		pr, err := client.Get(base + p.path)
		if err != nil {
			continue
		}
		pb, _ := io.ReadAll(io.LimitReader(pr.Body, 16*1024))
		_ = pr.Body.Close()
		bodyStr := string(pb)
		if p.hit(pr.StatusCode, bodyStr) {
			snip := strings.TrimSpace(bodyStr)
			if len(snip) > 80 {
				snip = snip[:80] + "..."
			}
			findings = append(findings, evidence.Finding{
				RuleID:   "http/exposed-sensitive-path",
				Engine:   "http",
				Severity: p.sev,
				CWE:      "CWE-538",
				Title:    p.desc,
				Target:   base + p.path,
				Proof:    fmt.Sprintf("GET %s -> HTTP %d (%q)", p.path, pr.StatusCode, snip),
				FixHint:  "Deny public access to dotfiles, metadata directories, and debug endpoints at the router or web server.",
			})
		}
	}

	// 2b. Read-only GraphQL introspection check on /graphql.
	gqlURL := base + "/graphql"
	if strings.HasSuffix(strings.ToLower(u.Path), "/graphql") {
		gqlURL = targetURL
	}
	greq, _ := http.NewRequest(http.MethodPost, gqlURL, strings.NewReader(`{"query":"{__schema{queryType{name}}}"}`))
	greq.Header.Set("Content-Type", "application/json")
	if opts.AuthHeader != "" {
		greq.Header.Set("Authorization", opts.AuthHeader)
	}
	if gresp, gerr := client.Do(greq); gerr == nil {
		gb, _ := io.ReadAll(io.LimitReader(gresp.Body, 16*1024))
		_ = gresp.Body.Close()
		gs := string(gb)
		if gresp.StatusCode == 200 && strings.Contains(gs, `"__schema"`) && strings.Contains(gs, `"queryType"`) {
			findings = append(findings, evidence.Finding{
				RuleID:   "http/graphql-introspection-enabled",
				Engine:   "http",
				Severity: "medium",
				CWE:      "CWE-200",
				Title:    "GraphQL schema introspection enabled",
				Target:   gqlURL,
				Proof:    `POST /graphql {__schema{queryType{name}}} returned HTTP 200 with schema metadata`,
				FixHint:  "Disable GraphQL introspection outside local development environments.",
			})
		}
	}

	// 3. JWT alg=none check (only when Authorization carries a Bearer JWT).
	if strings.HasPrefix(opts.AuthHeader, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(opts.AuthHeader, "Bearer "))
		if forged, ok := forgeAlgNoneJWT(tok); ok && resp.StatusCode == 200 {
			jreq, _ := http.NewRequest(http.MethodGet, targetURL, nil)
			jreq.Header.Set("Authorization", "Bearer "+forged)
			jresp, jerr := client.Do(jreq)
			if jerr == nil {
				jb, _ := io.ReadAll(io.LimitReader(jresp.Body, 64*1024))
				_ = jresp.Body.Close()
				if jresp.StatusCode == 200 && string(jb) == string(baseBody) && len(jb) > 0 {
					findings = append(findings, evidence.Finding{
						RuleID:   "http/jwt-alg-none",
						Engine:   "http",
						Severity: "critical",
						CWE:      "CWE-347",
						Title:    "Endpoint accepts unsigned JWT with alg=none",
						Target:   targetURL,
						Proof:    "Unsigned alg=none JWT returned identical HTTP 200 response body",
						FixHint:  "Pin accepted signing algorithms explicitly and reject alg=none tokens.",
					})
				}
			}
		}
	}

	// 4. Differential authorization check when two tokens are supplied.
	if opts.TokenA != "" && opts.TokenB != "" {
		bodyA, codeA := getWithAuth(client, targetURL, opts.TokenA)
		bodyB, codeB := getWithAuth(client, targetURL, opts.TokenB)
		if codeA == 200 && codeB == 200 && len(bodyA) > 0 && bodyA == bodyB {
			findings = append(findings, evidence.Finding{
				RuleID:   "http/idor-differential",
				Engine:   "http",
				Severity: "high",
				CWE:      "CWE-639",
				Title:    "Two distinct credentials received identical private HTTP 200 response",
				Target:   targetURL,
				Proof:    fmt.Sprintf("Token A (200, %dB) == Token B (200, %dB)", len(bodyA), len(bodyB)),
				FixHint:  "Enforce object-level ownership checks comparing the authenticated subject against the resource owner.",
			})
		}
	}

	return findings, nil
}

func getWithAuth(client *http.Client, targetURL, token string) (string, int) {
	req, _ := http.NewRequest(http.MethodGet, targetURL, nil)
	if !strings.Contains(token, " ") {
		token = "Bearer " + token
	}
	req.Header.Set("Authorization", token)
	resp, err := client.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return string(b), resp.StatusCode
}

func forgeAlgNoneJWT(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", false
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	return hdr + "." + parts[1] + ".", true
}

func looksLikeHTML(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "<!doctype html") || strings.HasPrefix(low, "<html")
}

func isLocalOrPrivate(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}
