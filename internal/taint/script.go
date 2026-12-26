package taint

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

var (
	jsAssignRe   = regexp.MustCompile(`^\s*(?:const|let|var)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+?);?\s*$`)
	pyAssignRe   = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$`)
	jsSourceRe   = regexp.MustCompile(`(?:req\.(?:query|params|body|headers)|searchParams\.get\()`)
	pySourceRe   = regexp.MustCompile(`(?:request\.(?:args|form|values|json|headers))`)
	sqlSinkRe    = regexp.MustCompile(`(?i)\.(?:query|execute|\$queryRawUnsafe)\s*\((.+)\)`)
	cmdSinkRe    = regexp.MustCompile(`(?i)(?:\bexec(?:Sync)?|\bos\.system|\bsubprocess\.(?:run|Popen|call))\s*\((.+)\)`)
	ssrfSinkRe   = regexp.MustCompile(`(?i)(?:\bfetch|\baxios\.(?:get|post)|\brequests\.(?:get|post))\s*\((.+)\)`)
	xssSinkRe    = regexp.MustCompile(`(?i)(?:\.innerHTML\s*=|render_template_string\s*\()(.+)`)
	identTokenRe = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\b`)
)

// AnalyzeScript tracks multi-line intra-file taint across JS/TS and Python files.
func AnalyzeScript(target, content string) []evidence.Finding {
	low := strings.ToLower(target)
	isPy := strings.HasSuffix(low, ".py")
	isJS := strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".mjs") ||
		strings.HasSuffix(low, ".cjs") || strings.HasSuffix(low, ".ts") ||
		strings.HasSuffix(low, ".tsx") || strings.HasSuffix(low, ".jsx")
	if !isPy && !isJS {
		return nil
	}

	sourceRe := jsSourceRe
	assignRe := jsAssignRe
	if isPy {
		sourceRe = pySourceRe
		assignRe = pyAssignRe
	}

	tainted := make(map[string]string)
	var out []evidence.Finding
	seen := make(map[string]bool)

	add := func(ruleID, sev, cwe, title string, line int, proof, fix string) {
		id := evidence.ComputeID(ruleID, target, line, proof)
		if seen[id] {
			return
		}
		seen[id] = true
		out = append(out, evidence.Finding{
			ID:       id,
			RuleID:   ruleID,
			Engine:   "code",
			Severity: sev,
			CWE:      cwe,
			Title:    title,
			Target:   target,
			Line:     line,
			Proof:    proof,
			FixHint:  fix,
		})
	}

	for idx, rawLine := range strings.Split(content, "\n") {
		lineNo := idx + 1
		line := stripLineComment(rawLine, isPy)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || len(trimmed) > 1500 {
			continue
		}

		// Reset taint map loosely on top-level Python def or JS function declaration.
		if (isPy && strings.HasPrefix(rawLine, "def ")) ||
			(isJS && (strings.HasPrefix(trimmed, "function ") || strings.HasPrefix(trimmed, "export function "))) {
			tainted = make(map[string]string)
		}

		if m := assignRe.FindStringSubmatch(line); len(m) == 3 {
			varName, rhs := m[1], m[2]
			if varName != "return" && varName != "if" {
				if isNumericWrap(rhs) {
					delete(tainted, varName)
				} else if sourceRe.MatchString(rhs) {
					tainted[varName] = fmt.Sprintf("request input -> %s (L%d)", varName, lineNo)
				} else if prov := findTaintedRef(rhs, tainted); prov != "" {
					tainted[varName] = fmt.Sprintf("%s -> %s (L%d)", prov, varName, lineNo)
				}
			}
		}

		if m := sqlSinkRe.FindStringSubmatch(line); len(m) == 2 {
			if prov := exprProv(m[1], sourceRe, tainted, lineNo); prov != "" && isDynamicSQL(m[1]) {
				add("taint/sql-injection", "critical", "CWE-89",
					"Tainted request input reaches SQL sink", lineNo,
					fmt.Sprintf("%s -> SQL at L%d", prov, lineNo),
					"Use parameterized queries instead of interpolating input into SQL strings.")
			}
		}
		if m := cmdSinkRe.FindStringSubmatch(line); len(m) == 2 {
			if isPy && strings.Contains(line, "subprocess.") && !strings.Contains(line, "shell=True") {
				continue
			}
			if prov := exprProv(m[1], sourceRe, tainted, lineNo); prov != "" {
				add("taint/command-injection", "critical", "CWE-78",
					"Tainted request input reaches shell/command execution sink", lineNo,
					fmt.Sprintf("%s -> exec at L%d", prov, lineNo),
					"Pass command arguments as an array and disable shell=True.")
			}
		}
		if m := ssrfSinkRe.FindStringSubmatch(line); len(m) == 2 {
			if prov := exprProv(m[1], sourceRe, tainted, lineNo); prov != "" {
				add("taint/ssrf", "high", "CWE-918",
					"Tainted request input reaches outbound HTTP request URL", lineNo,
					fmt.Sprintf("%s -> outbound HTTP at L%d", prov, lineNo),
					"Allowlist permitted destinations and reject private/link-local IP ranges.")
			}
		}
		if m := xssSinkRe.FindStringSubmatch(line); len(m) == 2 {
			if prov := exprProv(m[1], sourceRe, tainted, lineNo); prov != "" {
				add("taint/xss-template", "high", "CWE-79",
					"Tainted request input flows into innerHTML / template evaluation", lineNo,
					fmt.Sprintf("%s -> HTML sink at L%d", prov, lineNo),
					"Use textContent or auto-escaped template variables.")
			}
		}
	}
	return out
}

func exprProv(expr string, sourceRe *regexp.Regexp, tainted map[string]string, line int) string {
	if sourceRe.MatchString(expr) {
		return fmt.Sprintf("request input (L%d)", line)
	}
	return findTaintedRef(expr, tainted)
}

func findTaintedRef(expr string, tainted map[string]string) string {
	for _, m := range identTokenRe.FindAllStringSubmatch(expr, -1) {
		if prov, ok := tainted[m[1]]; ok {
			return prov
		}
	}
	return ""
}

func isNumericWrap(rhs string) bool {
	low := strings.ToLower(strings.TrimSpace(rhs))
	return strings.HasPrefix(low, "parseint(") || strings.HasPrefix(low, "number(") ||
		strings.HasPrefix(low, "int(") || strings.HasPrefix(low, "float(")
}

func isDynamicSQL(arg string) bool {
	return !strings.Contains(arg, ",") || strings.Contains(arg, "+") ||
		strings.Contains(arg, "${") || strings.Contains(arg, "f\"") || strings.Contains(arg, "f'")
}

func stripLineComment(s string, isPy bool) string {
	if isPy {
		if idx := strings.IndexByte(s, '#'); idx >= 0 {
			return s[:idx]
		}
		return s
	}
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "//") {
		return ""
	}
	return s
}
