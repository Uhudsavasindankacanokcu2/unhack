package codeaudit

import "testing"

func TestScanTextRules(t *testing.T) {
	fakeKey := "sk_live_" + "9876543210abcdef123456"
	sample := `package main
func f() {
	q := fmt.Sprintf("SELECT * FROM u WHERE id='%s'", id)
	_ = exec.Command("sh", "-c", "cat "+p)
	_ = filepath.Join(base, r.URL.Query().Get("f"))
	tlsCfg := &tls.Config{InsecureSkipVerify: true}
	key := "` + fakeKey + `"
	_ = eval(userInput)
	_ = q; _ = key
}`
	fs := ScanText("app.go", sample)
	want := map[string]bool{
		"code/sql-string-concat":   false,
		"code/shell-exec-interp":   false,
		"code/path-traversal-join": false,
		"code/tls-skip-verify":     false,
		"code/hardcoded-secret":    false,
		"code/eval-dynamic":        false,
	}
	for _, f := range fs {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for rule, hit := range want {
		if !hit {
			t.Errorf("expected rule %s to trigger", rule)
		}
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
