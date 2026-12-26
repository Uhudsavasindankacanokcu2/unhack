package httpcheck

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPChecksAndExternalGuard(t *testing.T) {
	if _, err := Check("https://example.com/", Options{}); err == nil {
		t.Fatalf("expected external host to be refused without --allow-external")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
		switch r.URL.Path {
		case "/.env":
			_, _ = w.Write([]byte("DB_PASSWORD=supersecretvalue\n"))
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/graphql":
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case "/private":
			if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				_, _ = w.Write([]byte("Traceback (most recent call last):\n  File \"app.py\", line 1\n"))
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user1"}`))
	jwt := hdr + "." + pay + ".sig"

	findings, err := Check(srv.URL+"/private", Options{
		AuthHeader: "Bearer " + jwt,
		TokenA:     "tokA",
		TokenB:     "tokB",
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, need := range []string{
		"http/missing-security-headers",
		"http/cors-arbitrary-origin-creds",
		"http/cookie-missing-flags",
		"http/exposed-sensitive-path",
		"http/graphql-introspection-enabled",
		"http/stacktrace-disclosure",
		"http/jwt-alg-none",
		"http/idor-differential",
	} {
		if !seen[need] {
			t.Errorf("expected finding %s, got %+v", need, seen)
		}
	}
}
