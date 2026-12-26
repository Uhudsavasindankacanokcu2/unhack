package codeaudit

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/goast"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/taint"
)

type rule struct {
	id       string
	severity string
	cwe      string
	title    string
	fix      string
	fileKind string // "any", "code", "gha", "docker"
	re       *regexp.Regexp
}

var (
	awsPrefix  = "AKIA" + "[0-9A-Z]{16}"
	ghpPrefix  = "ghp_" + "[A-Za-z0-9]{20,}"
	skPrefix   = "sk_live_" + "[A-Za-z0-9]{16,}"
	pemPrefix  = "-----BEGIN " + "(?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
	secretExpr = awsPrefix + "|" + ghpPrefix + "|" + skPrefix + "|" + pemPrefix
	ignoreRe   = regexp.MustCompile(`(?://|#)\s*unhack:ignore\s+(\S+)\s+(.+)$`)
)

var rules = []rule{
	{
		id:       "code/sql-string-concat",
		severity: "high",
		cwe:      "CWE-89",
		title:    "SQL query built with string concatenation or interpolation",
		fix:      "Use parameterized queries / prepared statements instead of string concatenation.",
		fileKind: "code",
		re:       regexp.MustCompile(`(?i)(?:fmt\.Sprintf\s*\(\s*["\x60][^"\x60]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\x60]*%|["\x60][^"\x60]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\x60]*["\x60]\s*\+|f["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{|\x60[^\x60]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\x60]*\$\{)`),
	},
	{
		id:       "code/shell-exec-interp",
		severity: "high",
		cwe:      "CWE-78",
		title:    "Shell command invocation with dynamic input or shell=True",
		fix:      "Pass executable and arguments as separate slice elements without invoking a shell.",
		fileKind: "code",
		re:       regexp.MustCompile(`(?i)(?:exec\.Command\s*\(\s*"(?:sh|bash)"\s*,\s*"-c"\s*,|os\.system\s*\([^)]*[+f{]|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True|child_process\.exec\s*\(\s*\x60[^\x60]*\$\{)`),
	},
	{
		id:       "code/path-traversal-join",
		severity: "high",
		cwe:      "CWE-22",
		title:    "Filesystem path join directly consumes HTTP/request parameter",
		fix:      "Canonicalize with filepath.Clean/Abs and verify the path stays inside the intended base directory.",
		fileKind: "code",
		re:       regexp.MustCompile(`(?i)(?:filepath\.Join|path\.join|os\.path\.join)\s*\([^)]*(?:r\.URL\.Query|req\.query|req\.params|request\.args|params\[)`),
	},
	{
		id:       "code/tls-skip-verify",
		severity: "high",
		cwe:      "CWE-295",
		title:    "TLS certificate verification disabled",
		fix:      "Remove InsecureSkipVerify/verify=False and configure proper CA roots instead.",
		fileKind: "code",
		re:       regexp.MustCompile(`(?i)(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)`),
	},
	{
		id:       "code/hardcoded-secret",
		severity: "critical",
		cwe:      "CWE-798",
		title:    "Hardcoded credential or private key literal detected",
		fix:      "Rotate the credential and load it from an environment variable or secret manager.",
		fileKind: "any",
		re:       regexp.MustCompile(secretExpr),
	},
	{
		id:       "code/eval-dynamic",
		severity: "high",
		cwe:      "CWE-95",
		title:    "Dynamic code evaluation via eval() or new Function()",
		fix:      "Replace dynamic evaluation with structured parsing or a static dispatch table.",
		fileKind: "code",
		re:       regexp.MustCompile(`\b(?:eval\s*\(\s*[^"'0-9\s)]|new\s+Function\s*\()`),
	},
	{
		id:       "code/cors-wildcard-creds",
		severity: "high",
		cwe:      "CWE-942",
		title:    "CORS wildcard origin paired with credentials",
		fix:      "Use an explicit origin allowlist instead of wildcard when credentials are allowed.",
		fileKind: "code",
		re:       regexp.MustCompile(`(?is)Access-Control-Allow-Origin[^\n]*\*[^\n]*\n?[^\n]*Access-Control-Allow-Credentials[^\n]*true|Access-Control-Allow-Credentials[^\n]*true[^\n]*Access-Control-Allow-Origin[^\n]*\*`),
	},
	{
		id:       "code/gha-script-injection",
		severity: "critical",
		cwe:      "CWE-94",
		title:    "GitHub Actions run step interpolates untrusted event expression",
		fix:      "Pass untrusted github.event fields through an intermediate env: variable and quote it in shell.",
		fileKind: "gha",
		re:       regexp.MustCompile(`\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|message|head\.ref)`),
	},
	{
		id:       "code/docker-root-curl-pipe",
		severity: "medium",
		cwe:      "CWE-829",
		title:    "Dockerfile pipes remote script straight into shell or sets chmod 777",
		fix:      "Download release artifacts with verified SHA-256 checksums and apply least-privilege file modes.",
		fileKind: "docker",
		re:       regexp.MustCompile(`(?i)(?:(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)\b|chmod\s+(?:-R\s+)?777\b)`),
	},
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"target":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
}

// ScanDir recursively inspects source files, Dockerfiles, and GitHub workflows.
func ScanDir(root string) ([]evidence.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		raw, rerr := os.ReadFile(root)
		if rerr != nil {
			return nil, rerr
		}
		return ScanText(filepath.Base(root), string(raw)), nil
	}

	var findings []evidence.Finding
	goFiles := make(map[string]string)
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if scanned >= 2000 {
			return fs.SkipAll
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() == 0 || fi.Size() > 2<<20 {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if !shouldScan(rel) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}
		scanned++
		if strings.HasSuffix(strings.ToLower(rel), ".go") {
			goFiles[rel] = string(raw)
			return nil
		}
		findings = append(findings, ScanText(rel, string(raw))...)
		return nil
	})
	if len(goFiles) > 0 {
		pkgFindings := goast.AnalyzePackageFiles(goFiles)
		for rel, src := range goFiles {
			perFile := append([]evidence.Finding{}, pkgFindings[rel]...)
			perFile = append(perFile, scanGoSecrets(rel, src)...)
			findings = append(findings, applyInlineIgnores(src, perFile)...)
		}
	}
	return findings, err
}

func scanGoSecrets(target, content string) []evidence.Finding {
	if strings.HasSuffix(strings.ToLower(target), "_test.go") {
		return nil
	}
	var out []evidence.Finding
	for i, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || len(trimmed) > 2000 || strings.HasPrefix(trimmed, "//") {
			continue
		}
		for _, r := range rules {
			if r.id != "code/hardcoded-secret" {
				continue
			}
			if r.re.MatchString(line) {
				snip := trimmed
				if len(snip) > 160 {
					snip = snip[:160] + "..."
				}
				out = append(out, evidence.Finding{
					ID:       evidence.ComputeID(r.id, target, i+1, snip),
					RuleID:   r.id,
					Engine:   "code",
					Severity: r.severity,
					CWE:      r.cwe,
					Title:    r.title,
					Target:   target,
					Line:     i + 1,
					Snippet:  snip,
					Proof:    snip,
					FixHint:  r.fix,
				})
			}
		}
	}
	return out
}

// ScanText evaluates static, AST taint (Go), and lexical taint (JS/TS/Python) rules
// against a single named text buffer.
func ScanText(target, content string) []evidence.Finding {
	low := strings.ToLower(target)
	if strings.HasSuffix(low, ".go") {
		out := append([]evidence.Finding{}, goast.AnalyzeFile(target, content)...)
		out = append(out, scanGoSecrets(target, content)...)
		return applyInlineIgnores(content, out)
	}

	kind := classifyFile(target)
	lines := strings.Split(content, "\n")
	var out []evidence.Finding
	seen := make(map[string]bool)

	for _, tf := range taint.AnalyzeScript(target, content) {
		if !seen[tf.ID] {
			seen[tf.ID] = true
			out = append(out, tf)
		}
	}

	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || len(trimmed) > 2000 {
			continue
		}
		for _, r := range rules {
			if r.fileKind == "gha" && kind != "gha" {
				continue
			}
			if r.fileKind == "docker" && kind != "docker" {
				continue
			}
			if r.fileKind == "code" && kind != "code" {
				continue
			}
			if r.id == "code/cors-wildcard-creds" {
				continue
			}
			if r.re.MatchString(line) {
				snip := trimmed
				if len(snip) > 160 {
					snip = snip[:160] + "..."
				}
				id := evidence.ComputeID(r.id, target, i+1, snip)
				if seen[id] {
					continue
				}
				seen[id] = true
				out = append(out, evidence.Finding{
					ID:       id,
					RuleID:   r.id,
					Engine:   "code",
					Severity: r.severity,
					CWE:      r.cwe,
					Title:    r.title,
					Target:   target,
					Line:     i + 1,
					Snippet:  snip,
					Proof:    snip,
					FixHint:  r.fix,
				})
			}
		}
	}

	// File-level CORS wildcard + credentials check.
	if kind == "code" && strings.Contains(content, "Access-Control-Allow-Origin") &&
		strings.Contains(content, "*") &&
		strings.Contains(content, "Access-Control-Allow-Credentials") &&
		strings.Contains(strings.ToLower(content), "true") {
		proof := "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true"
		out = append(out, evidence.Finding{
			ID:       evidence.ComputeID("code/cors-wildcard-creds", target, 1, proof),
			RuleID:   "code/cors-wildcard-creds",
			Engine:   "code",
			Severity: "high",
			CWE:      "CWE-942",
			Title:    "CORS wildcard origin paired with credentials",
			Target:   target,
			Line:     1,
			Proof:    proof,
			FixHint:  "Use an explicit origin allowlist instead of wildcard when credentials are allowed.",
		})
	}
	return applyInlineIgnores(content, out)
}

// applyInlineIgnores drops findings explicitly suppressed via
// `// unhack:ignore <rule-id[,rule-id...]> <reason>` or `# unhack:ignore ...`
// on the finding line or the immediately preceding line. Bare ignores without
// a reason (>= 3 chars) are rejected so suppressions stay auditable.
func applyInlineIgnores(content string, findings []evidence.Finding) []evidence.Finding {
	if len(findings) == 0 || !strings.Contains(content, "unhack:ignore") {
		return findings
	}
	lines := strings.Split(content, "\n")
	kept := make([]evidence.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Line >= 1 && f.Line <= len(lines) {
			if lineIgnoresRule(lines[f.Line-1], f.RuleID) {
				continue
			}
			if f.Line >= 2 && lineIgnoresRule(lines[f.Line-2], f.RuleID) {
				continue
			}
		}
		kept = append(kept, f)
	}
	return kept
}

func lineIgnoresRule(line, ruleID string) bool {
	m := ignoreRe.FindStringSubmatch(line)
	if len(m) != 3 {
		return false
	}
	reason := strings.TrimSpace(m[2])
	reason = strings.TrimSuffix(reason, "*/")
	reason = strings.TrimSpace(reason)
	if len(reason) < 3 {
		return false
	}
	for _, tok := range strings.Split(m[1], ",") {
		if strings.TrimSpace(tok) == ruleID {
			return true
		}
	}
	return false
}

// ChangedFiles returns the set of added/copied/modified/renamed relative file paths
// from git diff (staged or against diffRef).
func ChangedFiles(dir string, staged bool, diffRef string) (map[string]bool, error) {
	args := []string{"-C", dir, "diff", "--name-only", "--diff-filter=ACMR"}
	if staged {
		args = append(args, "--cached")
	} else if diffRef != "" {
		args = append(args, diffRef)
	}
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git diff failed: %w", err)
	}
	files := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		files[filepath.ToSlash(filepath.Clean(p))] = true
	}
	return files, nil
}

// FilterFindings keeps only findings whose Target matches an entry in changed.
func FilterFindings(findings []evidence.Finding, changed map[string]bool) []evidence.Finding {
	out := make([]evidence.Finding, 0, len(findings))
	for _, f := range findings {
		norm := filepath.ToSlash(filepath.Clean(f.Target))
		if changed[norm] {
			out = append(out, f)
		}
	}
	return out
}

func classifyFile(rel string) string {
	low := strings.ToLower(rel)
	base := strings.ToLower(filepath.Base(rel))
	if strings.Contains(low, ".github/workflows/") && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml")) {
		return "gha"
	}
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
		return "docker"
	}
	for _, ext := range []string{".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rs", ".rb", ".java", ".php"} {
		if strings.HasSuffix(low, ext) {
			return "code"
		}
	}
	return "other"
}

func shouldScan(rel string) bool {
	if classifyFile(rel) != "other" {
		return true
	}
	low := strings.ToLower(filepath.Base(rel))
	return strings.HasSuffix(low, ".env") || strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".toml") || strings.HasSuffix(low, ".json")
}
