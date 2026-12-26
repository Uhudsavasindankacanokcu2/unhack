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
// Cargo.lock, and requirements.txt.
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
