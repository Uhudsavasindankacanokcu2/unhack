package taint

import "testing"

func TestAnalyzeScriptJSAndPython(t *testing.T) {
	js := `function handle(req, res) {
  const uid = req.query.id;
  const q = "SELECT * FROM users WHERE id = " + uid;
  db.query(q);
  const next = req.body.url;
  fetch(next);
}
`
	jfs := AnalyzeScript("api.js", js)
	seen := make(map[string]bool)
	for _, f := range jfs {
		seen[f.RuleID] = true
	}
	if !seen["taint/sql-injection"] || !seen["taint/ssrf"] {
		t.Fatalf("expected JS SQLi and SSRF taint, got %+v", jfs)
	}

	py := `def view(request):
    name = request.args.get("name")
    os.system("ls " + name)
    return render_template_string(name)
`
	pfs := AnalyzeScript("app.py", py)
	pseen := make(map[string]bool)
	for _, f := range pfs {
		pseen[f.RuleID] = true
	}
	if !pseen["taint/command-injection"] || !pseen["taint/xss-template"] {
		t.Fatalf("expected Python CMDi and XSS taint, got %+v", pfs)
	}
}
