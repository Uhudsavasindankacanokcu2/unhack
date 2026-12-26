package depsaudit

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

var (
	suspiciousScriptRe = regexp.MustCompile(`(?i)\b(?:curl|wget|bash|sh\s+-c|node\s+-e|powershell|https?://)`)
	ghaUsesRe          = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)`)
	sha40Re            = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ScanDir checks dependency manifests and CI workflow files for supply-chain risks.
func ScanDir(root string) ([]evidence.Finding, error) {
	var findings []evidence.Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "target", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		base := strings.ToLower(filepath.Base(path))

		switch {
		case base == "package.json":
			raw, err := os.ReadFile(path)
			if err == nil {
				findings = append(findings, scanPackageJSON(rel, raw)...)
			}
		case strings.Contains(strings.ToLower(rel), ".github/workflows/") &&
			(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
			raw, err := os.ReadFile(path)
			if err == nil {
				findings = append(findings, scanWorkflow(rel, string(raw))...)
			}
		case base == "requirements.txt":
			raw, err := os.ReadFile(path)
			if err == nil {
				findings = append(findings, scanRequirements(rel, string(raw))...)
			}
		}
		return nil
	})
	return findings, err
}

func scanPackageJSON(rel string, raw []byte) []evidence.Finding {
	var pkg struct {
		Scripts         map[string]string `json:"scripts"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return nil
	}
	var out []evidence.Finding
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		cmd := pkg.Scripts[hook]
		if cmd != "" && suspiciousScriptRe.MatchString(cmd) {
			proof := hook + ": " + cmd
			out = append(out, evidence.Finding{
				RuleID:   "deps/npm-lifecycle-script",
				Engine:   "deps",
				Severity: "high",
				CWE:      "CWE-506",
				Title:    "Suspicious npm lifecycle install script",
				Target:   rel,
				Proof:    proof,
				FixHint:  "Remove remote fetches or shell execution from install lifecycle hooks.",
			})
		}
	}
	checkMap := func(m map[string]string) {
		for name, ver := range m {
			v := strings.TrimSpace(ver)
			if strings.HasPrefix(strings.ToLower(v), "http://") {
				out = append(out, evidence.Finding{
					RuleID:   "deps/insecure-http-dep",
					Engine:   "deps",
					Severity: "high",
					CWE:      "CWE-829",
					Title:    "Plaintext HTTP dependency URL",
					Target:   rel,
					Proof:    name + "@" + v,
					FixHint:  "Switch dependency source to HTTPS or a pinned registry version with lockfile integrity.",
				})
			} else if v == "*" || strings.EqualFold(v, "latest") {
				out = append(out, evidence.Finding{
					RuleID:   "deps/wildcard-version",
					Engine:   "deps",
					Severity: "low",
					CWE:      "CWE-1104",
					Title:    "Unpinned wildcard/latest dependency version",
					Target:   rel,
					Proof:    name + ": " + v,
					FixHint:  "Pin dependencies to an explicit version range and commit the lockfile.",
				})
			}
		}
	}
	checkMap(pkg.Dependencies)
	checkMap(pkg.DevDependencies)
	return out
}

func scanWorkflow(rel, content string) []evidence.Finding {
	var out []evidence.Finding
	for i, line := range strings.Split(content, "\n") {
		m := ghaUsesRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		action, ref := m[1], m[2]
		if !sha40Re.MatchString(ref) {
			out = append(out, evidence.Finding{
				RuleID:   "deps/unpinned-gha-action",
				Engine:   "deps",
				Severity: "medium",
				CWE:      "CWE-829",
				Title:    "GitHub Action not pinned to full commit SHA",
				Target:   rel,
				Line:     i + 1,
				Proof:    action + "@" + ref,
				FixHint:  "Pin actions to a full 40-character commit SHA with the version tag in a trailing comment.",
			})
		}
	}
	return out
}

func scanRequirements(rel, content string) []evidence.Finding {
	var out []evidence.Finding
	for i, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(t), "http://") || strings.Contains(strings.ToLower(t), " http://") {
			out = append(out, evidence.Finding{
				RuleID:   "deps/insecure-http-dep",
				Engine:   "deps",
				Severity: "high",
				CWE:      "CWE-829",
				Title:    "Plaintext HTTP dependency URL in requirements.txt",
				Target:   rel,
				Line:     i + 1,
				Proof:    t,
				FixHint:  "Use HTTPS and pin package hashes.",
			})
		}
	}
	return out
}
