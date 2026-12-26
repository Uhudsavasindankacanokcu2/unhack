package depsaudit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractPackagesAndOSVBatch(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\nrequire (\n\tgolang.org/x/net v0.10.0\n)\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.19"}}}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("flask==2.0.1\n# comment\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("[[package]]\nname = \"myproj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "poetry.lock"), []byte("[[package]]\nname = \"urllib3\"\nversion = \"2.0.7\"\n"), 0o600)

	pkgs, err := ExtractPackages(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 6 {
		t.Fatalf("expected 6 packages (skipping virtual uv root), got %+v", pkgs)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []json.RawMessage `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, len(req.Queries))
		for i := range results {
			if i == 0 {
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-test-0001"}}}
			} else {
				results[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer srv.Close()

	fs, err := QueryOSV(pkgs, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].RuleID != "deps/osv-vuln" {
		t.Fatalf("expected 1 OSV finding, got %+v", fs)
	}
}
