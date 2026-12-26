package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = "unhack-evidence/v1"

// Finding is a single deterministic security finding backed by verbatim proof.
type Finding struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Engine   string `json:"engine"`   // code, http, deps
	Severity string `json:"severity"` // critical, high, medium, low, info
	CWE      string `json:"cwe,omitempty"`
	Title    string `json:"title"`
	Target   string `json:"target"`
	Line     int    `json:"line,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
	Proof    string `json:"proof"`
	FixHint  string `json:"fix_hint,omitempty"`
}

// Summary aggregates finding counts by severity.
type Summary struct {
	Total       int    `json:"total"`
	Critical    int    `json:"critical"`
	High        int    `json:"high"`
	Medium      int    `json:"medium"`
	Low         int    `json:"low"`
	Info        int    `json:"info"`
	MaxSeverity string `json:"max_severity"`
}

// Bundle is a portable, receipt-hashed snapshot of findings for proof-of-fix verification.
type Bundle struct {
	Schema        string    `json:"schema"`
	Version       string    `json:"version"`
	Timestamp     time.Time `json:"timestamp"`
	Target        string    `json:"target"`
	Findings      []Finding `json:"findings"`
	Summary       Summary   `json:"summary"`
	ReceiptSHA256 string    `json:"receipt_sha256"`
}

// VerificationReport compares a baseline evidence bundle against a post-patch run.
type VerificationReport struct {
	BaselineReceipt string    `json:"baseline_receipt"`
	CurrentReceipt  string    `json:"current_receipt"`
	Fixed           []Finding `json:"fixed,omitempty"`
	StillOpen       []Finding `json:"still_open,omitempty"`
	Regressions     []Finding `json:"regressions,omitempty"`
	Verdict         string    `json:"verdict"` // VERIFIED_FIXED, STILL_OPEN, REGRESSION
}

// ComputeID returns a deterministic 16-hex SHA-256 identifier for a finding.
func ComputeID(ruleID, target string, line int, proof string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d|%s", ruleID, target, line, proof)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// SeverityRank maps severity names to sortable numeric priority.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical", "crit":
		return 4
	case "high":
		return 3
	case "medium", "med":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// BuildBundle sorts findings deterministically, computes counts, and seals ReceiptSHA256.
func BuildBundle(version, target string, findings []Finding) Bundle {
	out := make([]Finding, len(findings))
	copy(out, findings)
	for i := range out {
		if out[i].ID == "" {
			out[i].ID = ComputeID(out[i].RuleID, out[i].Target, out[i].Line, out[i].Proof)
		}
		out[i].Severity = strings.ToLower(out[i].Severity)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].Line < out[j].Line
	})

	sum := Summary{Total: len(out), MaxSeverity: "pass"}
	maxRank := -1
	h := sha256.New()
	for _, f := range out {
		switch f.Severity {
		case "critical":
			sum.Critical++
		case "high":
			sum.High++
		case "medium":
			sum.Medium++
		case "low":
			sum.Low++
		default:
			sum.Info++
		}
		if r := SeverityRank(f.Severity); r > maxRank {
			maxRank = r
			sum.MaxSeverity = f.Severity
		}
		fmt.Fprintf(h, "%s:%s\n", f.ID, f.RuleID)
	}

	return Bundle{
		Schema:        SchemaVersion,
		Version:       version,
		Timestamp:     time.Now().UTC(),
		Target:        target,
		Findings:      out,
		Summary:       sum,
		ReceiptSHA256: hex.EncodeToString(h.Sum(nil)),
	}
}

// Save writes a Bundle as pretty JSON.
func Save(path string, b Bundle) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// Load reads a Bundle from disk.
func Load(path string) (Bundle, error) {
	var b Bundle
	data, err := os.ReadFile(path)
	if err != nil {
		return b, err
	}
	err = json.Unmarshal(data, &b)
	return b, err
}

// Verify compares a baseline Bundle with a fresh post-patch Bundle.
func Verify(baseline, current Bundle) VerificationReport {
	baseMap := make(map[string]Finding, len(baseline.Findings))
	for _, f := range baseline.Findings {
		baseMap[f.ID] = f
	}
	curMap := make(map[string]Finding, len(current.Findings))
	for _, f := range current.Findings {
		curMap[f.ID] = f
	}

	rep := VerificationReport{
		BaselineReceipt: baseline.ReceiptSHA256,
		CurrentReceipt:  current.ReceiptSHA256,
		Verdict:         "VERIFIED_FIXED",
	}
	for id, bf := range baseMap {
		if _, ok := curMap[id]; ok {
			rep.StillOpen = append(rep.StillOpen, bf)
		} else {
			rep.Fixed = append(rep.Fixed, bf)
		}
	}
	for id, cf := range curMap {
		if _, ok := baseMap[id]; !ok {
			rep.Regressions = append(rep.Regressions, cf)
		}
	}
	sortFindings(rep.Fixed)
	sortFindings(rep.StillOpen)
	sortFindings(rep.Regressions)

	switch {
	case len(rep.Regressions) > 0:
		rep.Verdict = "REGRESSION"
	case len(rep.StillOpen) > 0:
		rep.Verdict = "STILL_OPEN"
	default:
		rep.Verdict = "VERIFIED_FIXED"
	}
	return rep
}

func sortFindings(s []Finding) {
	sort.Slice(s, func(i, j int) bool {
		ri, rj := SeverityRank(s[i].Severity), SeverityRank(s[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return s[i].ID < s[j].ID
	})
}

// RenderTable prints a concise human-readable findings report with receipt hash.
func RenderTable(b Bundle) string {
	var out strings.Builder
	fmt.Fprintf(&out, "unhack audit  [%s]  (%d finding(s), receipt %s)\n",
		strings.ToUpper(b.Summary.MaxSeverity), b.Summary.Total, shortHash(b.ReceiptSHA256))
	fmt.Fprintf(&out, "  target: %s\n", b.Target)
	if len(b.Findings) == 0 {
		out.WriteString("\nno security findings detected.\n")
		return out.String()
	}
	out.WriteByte('\n')
	for _, f := range b.Findings {
		loc := f.Target
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.Target, f.Line)
		}
		fmt.Fprintf(&out, "  [%-8s] %-32s %s\n", strings.ToUpper(f.Severity), f.RuleID, f.Title)
		fmt.Fprintf(&out, "             at %s  (id=%s, %s)\n", loc, f.ID, f.CWE)
	}
	fmt.Fprintf(&out, "\nsummary: %d critical, %d high, %d medium, %d low\n",
		b.Summary.Critical, b.Summary.High, b.Summary.Medium, b.Summary.Low)
	return out.String()
}

// RenderJSON renders a Bundle as indented JSON.
func RenderJSON(b Bundle) string {
	data, _ := json.MarshalIndent(b, "", "  ")
	return string(data) + "\n"
}

// RenderSARIF renders a SARIF 2.1.0 report compatible with GitHub Code Scanning.
func RenderSARIF(b Bundle) string {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine,omitempty"`
	}
	type sarifLoc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region *sarifRegion `json:"region,omitempty"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}
	results := make([]sarifResult, 0, len(b.Findings))
	for _, f := range b.Findings {
		lvl := "note"
		switch f.Severity {
		case "critical", "high":
			lvl = "error"
		case "medium":
			lvl = "warning"
		}
		var loc sarifLoc
		loc.PhysicalLocation.ArtifactLocation.URI = f.Target
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     lvl,
			Message:   sarifMsg{Text: fmt.Sprintf("%s | proof: %s | fix: %s", f.Title, f.Proof, f.FixHint)},
			Locations: []sarifLoc{loc},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    "unhack",
						"version": b.Version,
					},
				},
				"results": results,
			},
		},
	}
	data, _ := json.MarshalIndent(doc, "", "  ")
	return string(data) + "\n"
}

// RenderHTML renders a self-contained zero-CDN dark-theme HTML evidence report.
func RenderHTML(b Bundle) string {
	var rows strings.Builder
	for _, f := range b.Findings {
		color := "#3fb950"
		switch f.Severity {
		case "critical", "high":
			color = "#f85149"
		case "medium":
			color = "#d29922"
		case "low":
			color = "#58a6ff"
		}
		loc := f.Target
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.Target, f.Line)
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td><span style=\"color:%s;font-weight:700\">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr>\n",
			color,
			html.EscapeString(strings.ToUpper(f.Severity)),
			html.EscapeString(f.RuleID),
			html.EscapeString(f.Title),
			html.EscapeString(loc),
			html.EscapeString(f.Proof),
		))
	}
	if rows.Len() == 0 {
		rows.WriteString(`<tr><td colspan="5" style="color:#3fb950">no security findings detected</td></tr>`)
	}
	return fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>unhack evidence report</title>
<style>
body{background:#0d1117;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:24px;font-size:13px}
h1{font-size:18px;margin:0 0 6px}.meta{color:#8b949e;margin-bottom:18px}
table{width:100%%;border-collapse:collapse;background:#161b22;border:1px solid #30363d}
th,td{padding:9px 12px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top}
th{color:#8b949e;font-size:11px;text-transform:uppercase}code{color:#79c0ff;word-break:break-word}
</style></head><body>
<h1>unhack evidence report</h1>
<div class="meta">Target: %s &middot; Findings: %d &middot; Receipt: <code>%s</code></div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Location</th><th>Proof</th></tr></thead><tbody>
%s
</tbody></table></body></html>
`, html.EscapeString(b.Target), b.Summary.Total, html.EscapeString(shortHash(b.ReceiptSHA256)), rows.String())
}

// RenderVerifyTable prints a proof-of-fix verification summary.
func RenderVerifyTable(v VerificationReport) string {
	var out strings.Builder
	fmt.Fprintf(&out, "unhack verify  [%s]\n", v.Verdict)
	fmt.Fprintf(&out, "  baseline receipt: %s\n", shortHash(v.BaselineReceipt))
	fmt.Fprintf(&out, "  current receipt:  %s\n", shortHash(v.CurrentReceipt))
	fmt.Fprintf(&out, "  fixed: %d  still_open: %d  regressions: %d\n", len(v.Fixed), len(v.StillOpen), len(v.Regressions))
	for _, f := range v.Fixed {
		fmt.Fprintf(&out, "  [FIXED   ] %-32s %s (%s)\n", f.RuleID, f.Title, f.Target)
	}
	for _, f := range v.StillOpen {
		fmt.Fprintf(&out, "  [OPEN    ] %-32s %s (%s)\n", f.RuleID, f.Title, f.Target)
	}
	for _, f := range v.Regressions {
		fmt.Fprintf(&out, "  [REGRESS ] %-32s %s (%s)\n", f.RuleID, f.Title, f.Target)
	}
	return out.String()
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}
