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
	_ = os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("\"@babel/core@^7.20.0\":\n  version \"7.24.0\"\n\"minimist@npm:^1.2.5\":\n  version: 1.2.8\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\npackages:\n  '@scope/pkg@1.2.3':\n    resolution: {}\n  /axios@1.6.0(react@18.2.0):\n    resolution: {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "Gemfile.lock"), []byte("GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.15.4-x86_64-linux)\n      racc (~> 1.4)\n    rack (2.2.8)\n\nPLATFORMS\n  ruby\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(`{"packages":[{"name":"symfony/http-kernel","version":"v6.4.0"}],"packages-dev":[{"name":"phpunit/phpunit","version":"10.5.0"}]}`), 0o600)

	pkgs, err := ExtractPackages(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 14 {
		t.Fatalf("expected 14 packages across 10 lockfiles, got %d: %+v", len(pkgs), pkgs)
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
