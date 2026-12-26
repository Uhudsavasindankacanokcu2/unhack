package goast

import "testing"

func TestGoASTMultiLineTaintAndGuards(t *testing.T) {
	vuln := `package app
import (
	"crypto/tls"
	"database/sql"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
)
func handler(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("id")
	q := "SELECT email FROM users WHERE id = '" + uid + "'"
	_, _ = db.Query(q)

	cmdStr := "echo " + r.FormValue("name")
	_ = exec.Command("sh", "-c", cmdStr)

	p := r.PathValue("file")
	_, _ = os.ReadFile(p)
	_, _ = os.OpenFile(p, os.O_RDONLY, 0)
	http.ServeFile(w, r, p)

	var jp interface{ ParseUnverified(string, interface{}) error }
	_ = jp.ParseUnverified(r.Header.Get("Authorization"), nil)

	target := r.URL.Query().Get("url")
	_, _ = http.Get(target)
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)

	_ = &tls.Config{InsecureSkipVerify: true}
	_ = http.ListenAndServe(":8080", nil)
}
func generateToken() int { return rand.Int() }
`
	fs := AnalyzeFile("handler.go", vuln)
	seen := make(map[string]bool)
	for _, f := range fs {
		seen[f.RuleID] = true
	}
	for _, need := range []string{
		"ast/go-sqli-taint",
		"ast/go-cmdi-taint",
		"ast/go-pathtraversal-taint",
		"ast/go-jwt-unverified",
		"ast/go-ssrf-taint",
		"ast/go-open-redirect-taint",
		"ast/go-tls-insecure",
		"ast/go-http-missing-timeout",
		"ast/go-math-rand-secret",
	} {
		if !seen[need] {
			t.Errorf("expected %s, got %+v", need, seen)
		}
	}

	// Sanitized & guarded code must not trigger false positives.
	safe := `package app
import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)
func safeHandler(db *sql.DB, base string, r *http.Request) {
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	_, _ = db.Query("SELECT email FROM users WHERE id = $1", id)

	name := filepath.Base(r.URL.Query().Get("file"))
	full := filepath.Join(base, name)
	if strings.HasPrefix(full, base) {
		_, _ = os.ReadFile(full)
	}
	s := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	_ = s
}
`
	if got := AnalyzeFile("safe.go", safe); len(got) != 0 {
		t.Fatalf("expected 0 findings on sanitized code, got %+v", got)
	}

	// Test files must be skipped.
	if got := AnalyzeFile("handler_test.go", vuln); len(got) != 0 {
		t.Fatalf("expected test file to be skipped, got %+v", got)
	}
}

func TestGoASTInterProceduralPackageSummaries(t *testing.T) {
	helpers := `package api
import (
	"database/sql"
	"net/http"
	"path/filepath"
	"strings"
)
func extractUser(r *http.Request) string {
	return r.URL.Query().Get("user")
}
func normalize(v string) string {
	return strings.TrimSpace(v)
}
func safeBase(v string) string {
	return filepath.Base(v)
}
func runRawSQL(db *sql.DB, query string) {
	_, _ = db.Query(query)
}
`
	handlers := `package api
import (
	"database/sql"
	"net/http"
	"os"
)
func showUser(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	raw := extractUser(r)
	clean := normalize(raw)
	runRawSQL(db, "SELECT * FROM users WHERE name = '"+clean+"'")

	// Sanitized helper must not trigger path traversal.
	fname := safeBase(r.URL.Query().Get("f"))
	_, _ = os.ReadFile(fname)
}
`
	res := AnalyzePackageFiles(map[string]string{
		"pkg/api/helpers.go":  helpers,
		"pkg/api/handlers.go": handlers,
	})
	hFindings := res["pkg/api/handlers.go"]
	foundSQLi := false
	for _, f := range hFindings {
		if f.RuleID == "ast/go-sqli-taint" {
			foundSQLi = true
		}
		if f.RuleID == "ast/go-pathtraversal-taint" {
			t.Fatalf("unexpected path traversal on safeBase helper: %+v", f)
		}
	}
	if !foundSQLi {
		t.Fatalf("expected inter-procedural ast/go-sqli-taint in handlers.go, got %+v", res)
	}
}
