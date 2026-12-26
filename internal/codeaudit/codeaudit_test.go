package codeaudit

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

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

func TestInlineIgnoresRequireReason(t *testing.T) {
	src := `package app
import "crypto/tls"
func f() {
	// unhack:ignore ast/go-tls-insecure
	_ = &tls.Config{InsecureSkipVerify: true}
	// unhack:ignore ast/go-tls-insecure local self-signed dev proxy
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = &tls.Config{InsecureSkipVerify: true} // unhack:ignore ast/go-tls-insecure RFC1918 LAN device probe
}
`
	fs := ScanText("tls.go", src)
	if len(fs) != 1 {
		t.Fatalf("expected exactly 1 unsuppressed finding (bare ignore must not suppress), got %d: %+v", len(fs), fs)
	}
	if fs[0].RuleID != "ast/go-tls-insecure" || fs[0].Line != 5 {
		t.Fatalf("unexpected finding: %+v", fs[0])
	}

	// Verify script comment syntax with `# unhack:ignore <rule> <reason>`.
	js := "# unhack:ignore code/eval-dynamic legacy config parser\neval(userInput)\n"
	if got := ScanText("cfg.py", js); len(got) != 0 {
		t.Fatalf("expected reasoned python ignore to suppress, got %+v", got)
	}
}

func TestChangedFilesAndFilter(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "old.py"), []byte("eval(userInput)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "old.py")
	runGit("commit", "-q", "-m", "init")

	if err := os.WriteFile(filepath.Join(dir, "new.py"), []byte("eval(userInput)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "new.py")

	changed, err := ChangedFiles(dir, true, "")
	if err != nil {
		t.Fatalf("ChangedFiles staged: %v", err)
	}
	all, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	filtered := FilterFindings(all, changed)
	if len(filtered) != 1 || filtered[0].Target != "new.py" {
		t.Fatalf("expected only new.py finding after --staged filter, got %+v", filtered)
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
