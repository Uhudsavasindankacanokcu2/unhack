package depsaudit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

const DefaultOSVEndpoint = "https://api.osv.dev/v1/querybatch"

// Package represents a pinned dependency extracted from a lockfile or manifest.
type Package struct {
	Ecosystem string `json:"ecosystem"` // Go, npm, crates.io, PyPI
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
}

// ExtractPackages discovers pinned packages across go.mod, package-lock.json,
// yarn.lock, pnpm-lock.yaml, Cargo.lock, requirements.txt, uv.lock, poetry.lock,
// Gemfile.lock, and composer.lock.
func ExtractPackages(root string) ([]Package, error) {
	var pkgs []Package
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
		switch base {
		case "go.mod":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseGoMod(rel, string(raw))...)
			}
		case "package-lock.json":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parsePackageLock(rel, raw)...)
			}
		case "yarn.lock":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseYarnLock(rel, string(raw))...)
			}
		case "pnpm-lock.yaml":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parsePnpmLock(rel, string(raw))...)
			}
		case "cargo.lock":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseTOMLPackageLock(rel, string(raw), "crates.io")...)
			}
		case "uv.lock", "poetry.lock":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseTOMLPackageLock(rel, string(raw), "PyPI")...)
			}
		case "requirements.txt":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseRequirementsPinned(rel, string(raw))...)
			}
		case "gemfile.lock":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseGemfileLock(rel, string(raw))...)
			}
		case "composer.lock":
			if raw, err := os.ReadFile(path); err == nil {
				pkgs = append(pkgs, parseComposerLock(rel, raw)...)
			}
		}
		return nil
	})
	return pkgs, err
}

func parseGoMod(rel, content string) []Package {
	var out []Package
	inReq := false
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if idx := strings.Index(t, "//"); idx >= 0 {
			t = strings.TrimSpace(t[:idx])
		}
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "require (") {
			inReq = true
			continue
		}
		if inReq && t == ")" {
			inReq = false
			continue
		}
		if strings.HasPrefix(t, "require ") && !strings.Contains(t, "(") {
			fields := strings.Fields(strings.TrimPrefix(t, "require "))
			if len(fields) >= 2 {
				out = append(out, Package{Ecosystem: "Go", Name: fields[0], Version: strings.TrimPrefix(fields[1], "v"), Source: rel})
			}
			continue
		}
		if inReq {
			fields := strings.Fields(t)
			if len(fields) >= 2 {
				out = append(out, Package{Ecosystem: "Go", Name: fields[0], Version: strings.TrimPrefix(fields[1], "v"), Source: rel})
			}
		}
	}
	return out
}

func parsePackageLock(rel string, raw []byte) []Package {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil
	}
	var out []Package
	for k, v := range lock.Packages {
		if k == "" || v.Version == "" || !strings.Contains(k, "node_modules/") {
			continue
		}
		name := k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
		out = append(out, Package{Ecosystem: "npm", Name: name, Version: v.Version, Source: rel})
	}
	return out
}

func parseTOMLPackageLock(rel, content, ecosystem string) []Package {
	var out []Package
	var curName, curVer string
	skip := false
	flush := func() {
		if !skip && curName != "" && curVer != "" {
			out = append(out, Package{Ecosystem: ecosystem, Name: curName, Version: curVer, Source: rel})
		}
		curName, curVer, skip = "", "", false
	}
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "[[package]]" {
			flush()
			continue
		}
		if strings.HasPrefix(t, "[") && t != "[[package]]" {
			continue
		}
		if strings.HasPrefix(t, "name = ") {
			curName = strings.Trim(strings.TrimPrefix(t, "name = "), `"'`)
		} else if strings.HasPrefix(t, "version = ") {
			curVer = strings.Trim(strings.TrimPrefix(t, "version = "), `"'`)
		} else if strings.HasPrefix(t, "source = ") && (strings.Contains(t, "virtual") || strings.Contains(t, "editable")) {
			skip = true
		}
	}
	flush()
	return out
}

func parseRequirementsPinned(rel, content string) []Package {
	var out []Package
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if idx := strings.Index(t, "=="); idx > 0 {
			name := strings.TrimSpace(t[:idx])
			ver := strings.Fields(t[idx+2:])[0]
			ver = strings.TrimSuffix(ver, ";")
			if name != "" && ver != "" {
				out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: ver, Source: rel})
			}
		}
	}
	return out
}

// parseYarnLock extracts pinned npm packages from Yarn v1 classic and Yarn Berry lockfiles.
func parseYarnLock(rel, content string) []Package {
	var out []Package
	seen := make(map[string]bool)
	var curName string

	extractYarnName := func(header string) string {
		h := strings.TrimSuffix(strings.TrimSpace(header), ":")
		if comma := strings.IndexByte(h, ','); comma >= 0 {
			h = strings.TrimSpace(h[:comma])
		}
		h = strings.Trim(h, `"'`)
		if h == "" || strings.HasPrefix(h, "__") {
			return ""
		}
		// Handle scoped packages like @scope/pkg@^1.0.0 or @scope/pkg@npm:^1.0.0.
		searchFrom := 0
		if strings.HasPrefix(h, "@") {
			searchFrom = 1
		}
		at := strings.IndexByte(h[searchFrom:], '@')
		if at <= 0 {
			return ""
		}
		return h[:searchFrom+at]
	}

	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") && strings.HasSuffix(trimmed, ":") {
			curName = extractYarnName(trimmed)
			continue
		}
		if curName == "" {
			continue
		}
		var ver string
		if strings.HasPrefix(trimmed, "version ") {
			ver = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")), `"'`)
		} else if strings.HasPrefix(trimmed, "version:") {
			ver = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version:")), `"'`)
		}
		if ver != "" {
			key := curName + "@" + ver
			if !seen[key] {
				seen[key] = true
				out = append(out, Package{Ecosystem: "npm", Name: curName, Version: ver, Source: rel})
			}
			curName = ""
		}
	}
	return out
}

// parsePnpmLock extracts pinned npm packages from pnpm-lock.yaml (v6 and v9 formats).
func parsePnpmLock(rel, content string) []Package {
	var out []Package
	seen := make(map[string]bool)
	inPackages := false

	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			inPackages = (trimmed == "packages:")
			continue
		}
		if !inPackages {
			continue
		}
		// Top-level entries under packages: are indented by 2 spaces and end with ':'.
		if !strings.HasPrefix(raw, "  ") || strings.HasPrefix(raw, "   ") || !strings.HasSuffix(trimmed, ":") {
			continue
		}
		key := strings.TrimSuffix(trimmed, ":")
		key = strings.Trim(key, `"'`)
		key = strings.TrimPrefix(key, "/")
		if paren := strings.IndexByte(key, '('); paren >= 0 {
			key = key[:paren]
		}
		if key == "" {
			continue
		}
		// Find last '@' separating name and version (preserving leading @scope/).
		at := strings.LastIndexByte(key, '@')
		if at <= 0 || at+1 >= len(key) {
			continue
		}
		name := key[:at]
		ver := key[at+1:]
		if idx := strings.IndexByte(ver, '_'); idx > 0 {
			ver = ver[:idx]
		}
		if name == "" || ver == "" {
			continue
		}
		dedup := name + "@" + ver
		if !seen[dedup] {
			seen[dedup] = true
			out = append(out, Package{Ecosystem: "npm", Name: name, Version: ver, Source: rel})
		}
	}
	return out
}

// parseGemfileLock extracts top-level RubyGems specs from Gemfile.lock.
func parseGemfileLock(rel, content string) []Package {
	var out []Package
	seen := make(map[string]bool)
	inGem := false
	inSpecs := false

	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			inSpecs = false
			continue
		}
		if !strings.HasPrefix(raw, " ") {
			inGem = (trimmed == "GEM")
			inSpecs = false
			continue
		}
		if !inGem {
			continue
		}
		if raw == "  specs:" {
			inSpecs = true
			continue
		}
		if !inSpecs {
			continue
		}
		// Top-level resolved gems have exact 4-space indentation: "    rack (2.2.8)"
		if !strings.HasPrefix(raw, "    ") || strings.HasPrefix(raw, "     ") {
			continue
		}
		lp := strings.IndexByte(trimmed, '(')
		rp := strings.LastIndexByte(trimmed, ')')
		if lp <= 1 || rp <= lp+1 {
			continue
		}
		name := strings.TrimSpace(trimmed[:lp])
		ver := strings.TrimSpace(trimmed[lp+1 : rp])
		// Strip platform suffixes such as "1.15.4-x86_64-linux" or "1.15.4-arm64-darwin".
		for _, plat := range []string{"-x86_64-", "-arm64-", "-aarch64-", "-java", "-universal-", "-mingw", "-mswin"} {
			if idx := strings.Index(ver, plat); idx > 0 {
				ver = ver[:idx]
			}
		}
		if name != "" && ver != "" && !seen[name+"@"+ver] {
			seen[name+"@"+ver] = true
			out = append(out, Package{Ecosystem: "RubyGems", Name: name, Version: ver, Source: rel})
		}
	}
	return out
}

// parseComposerLock extracts pinned Packagist packages from PHP composer.lock.
func parseComposerLock(rel string, raw []byte) []Package {
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &lock); err != nil {
		return nil
	}
	var out []Package
	seen := make(map[string]bool)
	add := func(name, ver string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimPrefix(strings.TrimSpace(ver), "v")
		if name == "" || ver == "" || seen[name+"@"+ver] {
			return
		}
		seen[name+"@"+ver] = true
		out = append(out, Package{Ecosystem: "Packagist", Name: name, Version: ver, Source: rel})
	}
	for _, p := range lock.Packages {
		add(p.Name, p.Version)
	}
	for _, p := range lock.PackagesDev {
		add(p.Name, p.Version)
	}
	return out
}

// QueryOSV posts batched package lookups to OSV.dev (or endpoint override for tests).
func QueryOSV(pkgs []Package, endpoint string) ([]evidence.Finding, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	if endpoint == "" {
		endpoint = DefaultOSVEndpoint
	}
	const maxBatch = 500
	client := &http.Client{Timeout: 10 * time.Second}
	var findings []evidence.Finding

	for start := 0; start < len(pkgs); start += maxBatch {
		end := start + maxBatch
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]
		type osvQuery struct {
			Version string `json:"version"`
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
		}
		queries := make([]osvQuery, len(chunk))
		for i, p := range chunk {
			queries[i].Version = p.Version
			queries[i].Package.Name = p.Name
			queries[i].Package.Ecosystem = p.Ecosystem
		}
		body, err := json.Marshal(map[string]any{"queries": queries})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("osv endpoint returned HTTP %d", resp.StatusCode)
		}
		var parsed struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, err
		}
		for i, res := range parsed.Results {
			if i >= len(chunk) || len(res.Vulns) == 0 {
				continue
			}
			p := chunk[i]
			ids := make([]string, 0, len(res.Vulns))
			for _, v := range res.Vulns {
				ids = append(ids, v.ID)
			}
			proof := fmt.Sprintf("%s:%s@%s matched %s", p.Ecosystem, p.Name, p.Version, strings.Join(ids, ", "))
			findings = append(findings, evidence.Finding{
				RuleID:   "deps/osv-vuln",
				Engine:   "deps",
				Severity: "high",
				CWE:      "CWE-1035",
				Title:    fmt.Sprintf("Known OSV advisory for %s@%s", p.Name, p.Version),
				Target:   p.Source,
				Proof:    proof,
				FixHint:  "Upgrade to a patched version referenced by the advisory ID(s).",
			})
		}
	}
	return findings, nil
}
