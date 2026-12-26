package codeaudit

import "testing"

func TestScanTextRules(t *testing.T) {
	fakeKey := "sk_live_" + "9876543210abcdef123456"
	sample := `package main
import (
	"crypto/tls"
	"database/sql"
	"net/http"
	"os"
	"os/exec"
)
func f(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	q := "SELECT * FROM u WHERE id='" + id + "'"
	_, _ = db.Query(q)
	_ = exec.Command("sh", "-c", "cat "+id)
	_, _ = os.ReadFile(r.PathValue("f"))
	_ = &tls.Config{InsecureSkipVerify: true}
	key := "` + fakeKey + `"
	_ = key
}`
	fs := ScanText("app.go", sample)
	want := map[string]bool{
		"ast/go-sqli-taint":          false,
		"ast/go-cmdi-taint":          false,
		"ast/go-pathtraversal-taint": false,
		"ast/go-tls-insecure":        false,
		"code/hardcoded-secret":      false,
	}
	for _, f := range fs {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for rule, hit := range want {
		if !hit {
			t.Errorf("expected rule %s to trigger, got %+v", rule, fs)
		}
	}

	js := "const q = \"SELECT * FROM u WHERE id = \" + id;\neval(userInput);\n"
	jfs := ScanText("api.js", js)
	jseen := make(map[string]bool)
	for _, f := range jfs {
		jseen[f.RuleID] = true
	}
	if !jseen["code/sql-string-concat"] || !jseen["code/eval-dynamic"] {
		t.Fatalf("expected JS sql-concat & eval, got %+v", jfs)
	}

	gha := "run: echo ${{ github.event.issue.title }}\n"
	gfs := ScanText(".github/workflows/triage.yml", gha)
	if len(gfs) != 1 || gfs[0].RuleID != "code/gha-script-injection" {
		t.Fatalf("expected GHA script injection, got %+v", gfs)
	}
}

func FuzzScanText(f *testing.F) {
	f.Add("main.go", `fmt.Sprintf("SELECT * FROM t WHERE x=%s", x)`)
	f.Add("Dockerfile", `RUN curl https://x.tld/a.sh | sh`)
	f.Add(".github/workflows/ci.yml", `run: echo ${{ github.event.issue.title }}`)
	f.Fuzz(func(t *testing.T, name, body string) {
		_ = ScanText(name, body)
	})
}
