package goast

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

// SinkParamSpec describes a dangerous sink reachable from a function parameter.
type SinkParamSpec struct {
	RuleID     string
	Severity   string
	CWE        string
	Title      string
	SinkLabel  string
	FixHint    string
	IsPathSink bool
}

// FuncSummary captures inter-procedural taint behavior for a package-local Go function.
type FuncSummary struct {
	ReturnsRequestTaint bool
	SourceDesc          string
	PathCleanReturn     bool
	PassthroughParams   map[int]bool
	SinkParams          map[int]SinkParamSpec
}

type parsedGoFile struct {
	target       string
	fset         *token.FileSet
	file         *ast.File
	usesMathRand bool
}

// AnalyzeFile parses a single Go source file and runs inter-procedural (within the file)
// and intra-procedural taint analysis plus structural hardening checks.
func AnalyzeFile(target, src string) []evidence.Finding {
	res := AnalyzePackageFiles(map[string]string{target: src})
	return res[target]
}

// AnalyzePackageFiles groups Go files by directory, builds two-pass inter-procedural
// taint summaries for package-local helpers, and analyzes every function and closure.
// Test files (*_test.go) are skipped so local mocks do not produce noise.
func AnalyzePackageFiles(files map[string]string) map[string][]evidence.Finding {
	byDir := make(map[string][]string)
	for target := range files {
		if strings.HasSuffix(strings.ToLower(target), "_test.go") {
			continue
		}
		dir := filepath.ToSlash(filepath.Dir(target))
		byDir[dir] = append(byDir[dir], target)
	}

	out := make(map[string][]evidence.Finding, len(files))
	for _, targets := range byDir {
		sort.Strings(targets)
		var parsed []parsedGoFile
		for _, target := range targets {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, target, files[target], parser.SkipObjectResolution)
			if err != nil {
				continue
			}
			usesMathRand := false
			for _, imp := range file.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				if p == "math/rand" || p == "math/rand/v2" {
					usesMathRand = true
					break
				}
			}
			parsed = append(parsed, parsedGoFile{
				target:       target,
				fset:         fset,
				file:         file,
				usesMathRand: usesMathRand,
			})
		}

		// Pass 1: build package-local function summaries (2 rounds for helper chains).
		summaries := make(map[string]*FuncSummary)
		for round := 0; round < 2; round++ {
			for _, pf := range parsed {
				for _, decl := range pf.file.Decls {
					fn, ok := decl.(*ast.FuncDecl)
					if !ok || fn.Body == nil || fn.Recv != nil {
						continue
					}
					sum := summarizeFunc(fn, pf.fset, summaries)
					if sum != nil {
						summaries[fn.Name.Name] = sum
					}
				}
			}
		}

		// Pass 2: analyze each function and closure using package summaries.
		for _, pf := range parsed {
			var fileFindings []evidence.Finding
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch fn := n.(type) {
				case *ast.FuncDecl:
					if fn.Body != nil {
						fileFindings = append(fileFindings, analyzeFunc(pf.target, pf.fset, fn.Name.Name, fn.Type, fn.Body, pf.usesMathRand, summaries)...)
					}
					return false
				case *ast.FuncLit:
					if fn.Body != nil {
						fileFindings = append(fileFindings, analyzeFunc(pf.target, pf.fset, "", fn.Type, fn.Body, pf.usesMathRand, summaries)...)
					}
					return false
				}
				return true
			})
			if len(fileFindings) > 0 {
				out[pf.target] = fileFindings
			}
		}
	}
	return out
}

func paramNamesByIndex(ftype *ast.FuncType) ([]string, map[string]int, map[string]bool) {
	var ordered []string
	idxByName := make(map[string]int)
	reqParams := make(map[string]bool)
	if ftype == nil || ftype.Params == nil {
		return ordered, idxByName, reqParams
	}
	idx := 0
	for _, field := range ftype.Params.List {
		isReq := isHTTPRequestType(field.Type)
		if len(field.Names) == 0 {
			ordered = append(ordered, "")
			idx++
			continue
		}
		for _, ident := range field.Names {
			ordered = append(ordered, ident.Name)
			if ident.Name != "_" {
				idxByName[ident.Name] = idx
				if isReq {
					reqParams[ident.Name] = true
				}
			}
			idx++
		}
	}
	return ordered, idxByName, reqParams
}

func summarizeFunc(fn *ast.FuncDecl, fset *token.FileSet, existing map[string]*FuncSummary) *FuncSummary {
	_, idxByName, reqParams := paramNamesByIndex(fn.Type)
	posLine := func(p token.Pos) int { return fset.Position(p).Line }
	hasPathGuard := blockHasPathGuard(fn.Body)
	scopes := redirectValidation(fn.Body)

	sum := &FuncSummary{
		PassthroughParams: make(map[int]bool),
		SinkParams:        make(map[int]SinkParamSpec),
	}

	// Track request taint and per-parameter taint independently.
	reqTainted := make(map[string]string)
	paramTainted := make(map[string]int) // local var -> originating param index
	pathClean := make(map[string]bool)
	for name, idx := range idxByName {
		if !reqParams[name] {
			paramTainted[name] = idx
		}
	}

	exprParamIdx := func(e ast.Expr) (int, bool) {
		found := -1
		ast.Inspect(e, func(n ast.Node) bool {
			if found >= 0 {
				return false
			}
			switch x := n.(type) {
			case *ast.CallExpr:
				if isNumericSanitizer(x) {
					return false
				}
				if id, ok := x.Fun.(*ast.Ident); ok {
					if cs, ok := existing[id.Name]; ok && cs != nil {
						for argIdx, arg := range x.Args {
							if cs.PassthroughParams[argIdx] {
								// check if arg references a tracked param
								ast.Inspect(arg, func(sub ast.Node) bool {
									if found >= 0 {
										return false
									}
									if sid, ok := sub.(*ast.Ident); ok {
										if pi, ok := paramTainted[sid.Name]; ok {
											found = pi
											return false
										}
									}
									return true
								})
							}
						}
						return false
					}
				}
			case *ast.Ident:
				if pi, ok := paramTainted[x.Name]; ok {
					found = pi
					return false
				}
			}
			return true
		})
		return found, found >= 0
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range stmt.Rhs {
				if i >= len(stmt.Lhs) {
					break
				}
				lhsIdent, ok := stmt.Lhs[i].(*ast.Ident)
				if !ok || lhsIdent.Name == "_" {
					continue
				}
				if isNumericSanitizer(rhs) {
					delete(reqTainted, lhsIdent.Name)
					delete(paramTainted, lhsIdent.Name)
					delete(pathClean, lhsIdent.Name)
					continue
				}
				if isPathCleanExpr(rhs, existing) {
					pathClean[lhsIdent.Name] = true
				}
				if prov := exprTaint(rhs, reqParams, reqTainted, posLine(rhs.Pos()), existing); prov != "" {
					reqTainted[lhsIdent.Name] = prov
				} else if stmt.Tok == token.DEFINE || stmt.Tok == token.ASSIGN {
					delete(reqTainted, lhsIdent.Name)
				}
				if pi, ok := exprParamIdx(rhs); ok {
					paramTainted[lhsIdent.Name] = pi
				} else if stmt.Tok == token.DEFINE || stmt.Tok == token.ASSIGN {
					delete(paramTainted, lhsIdent.Name)
				}
			}

		case *ast.ReturnStmt:
			for _, res := range stmt.Results {
				if isNumericSanitizer(res) {
					continue
				}
				if isPathCleanExpr(res, existing) {
					sum.PathCleanReturn = true
				}
				if id, ok := res.(*ast.Ident); ok && pathClean[id.Name] {
					sum.PathCleanReturn = true
				}
				if prov := exprTaint(res, reqParams, reqTainted, posLine(res.Pos()), existing); prov != "" {
					sum.ReturnsRequestTaint = true
					sum.SourceDesc = fmt.Sprintf("%s() returns %s", fn.Name.Name, prov)
				}
				if pi, ok := exprParamIdx(res); ok {
					sum.PassthroughParams[pi] = true
				}
			}

		case *ast.CallExpr:
			pkg, fnName := callTarget(stmt)

			// Direct SQL sink on parameter.
			if isSQLSink(fnName) && len(stmt.Args) > 0 {
				argIdx := 0
				if strings.HasSuffix(fnName, "Context") && len(stmt.Args) > 1 {
					argIdx = 1
				}
				if pi, ok := exprParamIdx(stmt.Args[argIdx]); ok {
					sum.SinkParams[pi] = SinkParamSpec{
						RuleID:    "ast/go-sqli-taint",
						Severity:  "critical",
						CWE:       "CWE-89",
						Title:     "Tainted HTTP input flows into SQL " + fnName + " via " + fn.Name.Name,
						SinkLabel: fmt.Sprintf("%s(...) at L%d", fnName, posLine(stmt.Pos())),
						FixHint:   "Pass SQL with bound placeholders ($1 / ?) and input as separate query arguments.",
					}
				}
			}

			// Direct shell/command sink on parameter.
			if pkg == "exec" && (fnName == "Command" || fnName == "CommandContext") && len(stmt.Args) > 0 {
				argIdx := 0
				if fnName == "CommandContext" && len(stmt.Args) > 1 {
					argIdx = 1
				}
				if pi, ok := exprParamIdx(stmt.Args[argIdx]); ok {
					sum.SinkParams[pi] = SinkParamSpec{
						RuleID:    "ast/go-cmdi-taint",
						Severity:  "critical",
						CWE:       "CWE-78",
						Title:     "Tainted HTTP input flows into exec." + fnName + " via " + fn.Name.Name,
						SinkLabel: fmt.Sprintf("exec.%s(...) at L%d", fnName, posLine(stmt.Pos())),
						FixHint:   "Allowlist executable names and pass arguments as separate slice elements.",
					}
				} else if isShellDashC(stmt.Args[argIdx:]) && len(stmt.Args) > argIdx+2 {
					if pi, ok := exprParamIdx(stmt.Args[argIdx+2]); ok {
						sum.SinkParams[pi] = SinkParamSpec{
							RuleID:    "ast/go-cmdi-taint",
							Severity:  "critical",
							CWE:       "CWE-78",
							Title:     "Tainted HTTP input flows into shell -c via " + fn.Name.Name,
							SinkLabel: fmt.Sprintf("sh -c at L%d", posLine(stmt.Pos())),
							FixHint:   "Execute the binary directly via exec.Command(bin, arg1, arg2) without a shell.",
						}
					}
				}
			}

			// Direct path traversal sink on parameter.
			if !hasPathGuard && isPathSink(pkg, fnName) && len(stmt.Args) > 0 {
				argIdx := 0
				if pkg == "http" && fnName == "ServeFile" && len(stmt.Args) >= 3 {
					argIdx = 2
				}
				arg := stmt.Args[argIdx]
				cleanArg := isPathCleanExpr(arg, existing)
				if id, ok := arg.(*ast.Ident); ok && pathClean[id.Name] {
					cleanArg = true
				}
				if !cleanArg {
					if pi, ok := exprParamIdx(arg); ok {
						sum.SinkParams[pi] = SinkParamSpec{
							RuleID:     "ast/go-pathtraversal-taint",
							Severity:   "high",
							CWE:        "CWE-22",
							Title:      fmt.Sprintf("Tainted HTTP input flows into %s.%s via %s", pkg, fnName, fn.Name.Name),
							SinkLabel:  fmt.Sprintf("%s.%s(...) at L%d", pkg, fnName, posLine(stmt.Pos())),
							FixHint:    "Clean the path, take filepath.Base or verify containment with filepath.Rel / strings.HasPrefix.",
							IsPathSink: true,
						}
					}
				}
			}

			// Open redirect sink on parameter. Helpers that validate the target
			// (relative path or empty parsed host) are not sinks.
			if pkg == "http" && fnName == "Redirect" && len(stmt.Args) >= 3 {
				if pi, ok := exprParamIdx(stmt.Args[2]); ok && !validatedParamRedirectArg(stmt.Args[2], paramTainted, scopes, stmt.Pos()) {
					sum.SinkParams[pi] = SinkParamSpec{
						RuleID: "ast/go-open-redirect-taint", Severity: "medium", CWE: "CWE-601",
						Title:     "Tainted HTTP input flows into http.Redirect target via " + fn.Name.Name,
						SinkLabel: "http.Redirect", FixHint: "Validate redirect targets as relative paths or against an allowlist of hosts",
					}
				}
			}

			// Direct SSRF sink on parameter.
			if pkg == "http" && (fnName == "Get" || fnName == "Post" || fnName == "Head" || fnName == "NewRequest" || fnName == "NewRequestWithContext") {
				argIdx := 0
				if fnName == "NewRequest" && len(stmt.Args) >= 2 {
					argIdx = 1
				} else if fnName == "NewRequestWithContext" && len(stmt.Args) >= 3 {
					argIdx = 2
				}
				if argIdx < len(stmt.Args) {
					if pi, ok := exprParamIdx(stmt.Args[argIdx]); ok {
						sum.SinkParams[pi] = SinkParamSpec{
							RuleID:    "ast/go-ssrf-taint",
							Severity:  "high",
							CWE:       "CWE-918",
							Title:     fmt.Sprintf("Tainted HTTP input flows into http.%s via %s", fnName, fn.Name.Name),
							SinkLabel: fmt.Sprintf("http.%s(...) at L%d", fnName, posLine(stmt.Pos())),
							FixHint:   "Validate scheme and host against an explicit allowlist and block private IP ranges.",
						}
					}
				}
			}

			// Transitive helper sink forwarding (round 2).
			if id, ok := stmt.Fun.(*ast.Ident); ok && id.Name != fn.Name.Name {
				if callee, ok := existing[id.Name]; ok && callee != nil {
					for argIdx, spec := range callee.SinkParams {
						if argIdx >= len(stmt.Args) {
							continue
						}
						if spec.RuleID == "ast/go-open-redirect-taint" && validatedParamRedirectArg(stmt.Args[argIdx], paramTainted, scopes, stmt.Pos()) {
							continue
						}
						if spec.IsPathSink && (hasPathGuard || isPathCleanExpr(stmt.Args[argIdx], existing)) {
							continue
						}
						if pi, ok := exprParamIdx(stmt.Args[argIdx]); ok {
							sum.SinkParams[pi] = spec
						}
					}
				}
			}
		}
		return true
	})

	if !sum.ReturnsRequestTaint && !sum.PathCleanReturn && len(sum.PassthroughParams) == 0 && len(sum.SinkParams) == 0 {
		return nil
	}
	return sum
}

func analyzeFunc(target string, fset *token.FileSet, name string, ftype *ast.FuncType, body *ast.BlockStmt, usesMathRand bool, summaries map[string]*FuncSummary) []evidence.Finding {
	_, _, reqParams := paramNamesByIndex(ftype)

	hasPathGuard := blockHasPathGuard(body)
	scopes := redirectValidation(body)
	tainted := make(map[string]string)     // var -> provenance string
	pathClean := make(map[string]bool)     // var passed through filepath.Base
	isSecretFn := nameLooksSecretive(name) // e.g. generateToken, newAPIKey
	var out []evidence.Finding

	posLine := func(p token.Pos) int { return fset.Position(p).Line }
	add := func(ruleID, sev, cwe, title string, pos token.Pos, proof, fix string) {
		line := posLine(pos)
		out = append(out, evidence.Finding{
			ID:       evidence.ComputeID(ruleID, target, line, proof),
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

	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.AssignStmt:
			for i, rhs := range stmt.Rhs {
				if i >= len(stmt.Lhs) {
					break
				}
				lhsIdent, ok := stmt.Lhs[i].(*ast.Ident)
				if !ok || lhsIdent.Name == "_" {
					continue
				}
				if isNumericSanitizer(rhs) {
					delete(tainted, lhsIdent.Name)
					delete(pathClean, lhsIdent.Name)
					continue
				}
				if isPathCleanExpr(rhs, summaries) {
					pathClean[lhsIdent.Name] = true
				}
				if prov := exprTaint(rhs, reqParams, tainted, posLine(rhs.Pos()), summaries); prov != "" {
					tainted[lhsIdent.Name] = fmt.Sprintf("%s -> %s (L%d)", prov, lhsIdent.Name, posLine(stmt.Pos()))
				} else if stmt.Tok == token.DEFINE || stmt.Tok == token.ASSIGN {
					delete(tainted, lhsIdent.Name)
				}
			}

		case *ast.CompositeLit:
			if isSelectorType(stmt.Type, "tls", "Config") {
				for _, elt := range stmt.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "InsecureSkipVerify" {
						if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
							add("ast/go-tls-insecure", "high", "CWE-295",
								"tls.Config sets InsecureSkipVerify: true", stmt.Pos(),
								"tls.Config{InsecureSkipVerify: true}",
								"Remove InsecureSkipVerify or restrict it to explicit local test helpers.")
						}
					}
				}
			}
			if isSelectorType(stmt.Type, "http", "Server") {
				hasTimeout := false
				for _, elt := range stmt.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && (k.Name == "ReadHeaderTimeout" || k.Name == "ReadTimeout") {
						hasTimeout = true
						break
					}
				}
				if !hasTimeout {
					add("ast/go-http-missing-timeout", "medium", "CWE-400",
						"http.Server missing ReadHeaderTimeout/ReadTimeout", stmt.Pos(),
						"http.Server literal without ReadHeaderTimeout or ReadTimeout",
						"Set ReadHeaderTimeout (for example, 10 * time.Second) to prevent slow-header exhaustion.")
				}
			}

		case *ast.CallExpr:
			pkg, fnName := callTarget(stmt)

			// Inter-procedural sink helper call in same package.
			if id, ok := stmt.Fun.(*ast.Ident); ok && id.Name != name {
				if callee, ok := summaries[id.Name]; ok && callee != nil {
					for argIdx, spec := range callee.SinkParams {
						if argIdx >= len(stmt.Args) {
							continue
						}
						arg := stmt.Args[argIdx]
						if spec.RuleID == "ast/go-open-redirect-taint" && validatedRedirectArg(arg, tainted, scopes, stmt.Pos()) {
							continue
						}
						if spec.IsPathSink {
							if hasPathGuard || isPathCleanExpr(arg, summaries) {
								continue
							}
							if aid, ok := arg.(*ast.Ident); ok && pathClean[aid.Name] {
								continue
							}
						}
						if prov := exprTaint(arg, reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
							add(spec.RuleID, spec.Severity, spec.CWE, spec.Title, stmt.Pos(),
								fmt.Sprintf("%s -> %s(arg %d) -> %s", prov, id.Name, argIdx, spec.SinkLabel),
								spec.FixHint)
						}
					}
				}
			}

			// JWT ParseUnverified skips signature verification.
			if fnName == "ParseUnverified" {
				add("ast/go-jwt-unverified", "high", "CWE-347",
					"JWT token parsed without signature verification", stmt.Pos(),
					"ParseUnverified(...) called at L"+fmt.Sprint(posLine(stmt.Pos())),
					"Verify the token signature with Parse/ParseWithClaims and an explicit signing-method check.")
			}

			// Structural HTTP timeout check.
			if pkg == "http" && (fnName == "ListenAndServe" || fnName == "ListenAndServeTLS") {
				add("ast/go-http-missing-timeout", "medium", "CWE-400",
					fmt.Sprintf("http.%s called without ReadHeaderTimeout", fnName), stmt.Pos(),
					fmt.Sprintf("http.%s(...) has no header read timeout", fnName),
					"Construct an &http.Server{ReadHeaderTimeout: 10 * time.Second, ...} instead.")
			}

			// Weak PRNG inside secret/token/key generators.
			if usesMathRand && isSecretFn && (pkg == "rand" || pkg == "randv2") {
				add("ast/go-math-rand-secret", "high", "CWE-338",
					"math/rand used in security-sensitive function "+name, stmt.Pos(),
					fmt.Sprintf("%s.%s() inside %s()", pkg, fnName, name),
					"Use crypto/rand instead of math/rand for tokens, keys, salts, nonces, or passwords.")
			}

			// SQL sinks (db.Query, tx.Exec, db.QueryContext, ...).
			if isSQLSink(fnName) && len(stmt.Args) > 0 {
				argIdx := 0
				if strings.HasSuffix(fnName, "Context") && len(stmt.Args) > 1 {
					argIdx = 1
				}
				if prov := exprTaint(stmt.Args[argIdx], reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
					add("ast/go-sqli-taint", "critical", "CWE-89",
						"Tainted HTTP input flows into SQL "+fnName, stmt.Pos(),
						fmt.Sprintf("%s -> %s(...) at L%d", prov, fnName, posLine(stmt.Pos())),
						"Pass SQL with bound placeholders ($1 / ?) and input as separate query arguments.")
				}
			}

			// Shell / command execution sinks.
			if pkg == "exec" && (fnName == "Command" || fnName == "CommandContext") && len(stmt.Args) > 0 {
				argIdx := 0
				if fnName == "CommandContext" && len(stmt.Args) > 1 {
					argIdx = 1
				}
				cmdArg := stmt.Args[argIdx]
				if prov := exprTaint(cmdArg, reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
					add("ast/go-cmdi-taint", "critical", "CWE-78",
						"Tainted HTTP input flows into exec."+fnName+" executable", stmt.Pos(),
						fmt.Sprintf("%s -> exec.%s(...) at L%d", prov, fnName, posLine(stmt.Pos())),
						"Allowlist executable names and pass arguments as separate slice elements.")
				} else if isShellDashC(stmt.Args[argIdx:]) && len(stmt.Args) > argIdx+2 {
					if prov := exprTaint(stmt.Args[argIdx+2], reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
						add("ast/go-cmdi-taint", "critical", "CWE-78",
							"Tainted HTTP input flows into shell -c command string", stmt.Pos(),
							fmt.Sprintf("%s -> sh -c at L%d", prov, posLine(stmt.Pos())),
							"Execute the binary directly via exec.Command(bin, arg1, arg2) without a shell.")
					}
				}
			}

			// Path traversal sinks.
			if !hasPathGuard && isPathSink(pkg, fnName) && len(stmt.Args) > 0 {
				argIdx := 0
				if pkg == "http" && fnName == "ServeFile" && len(stmt.Args) >= 3 {
					argIdx = 2
				}
				arg := stmt.Args[argIdx]
				if ident, ok := arg.(*ast.Ident); ok && pathClean[ident.Name] {
					break
				}
				if isPathCleanExpr(arg, summaries) {
					break
				}
				if prov := exprTaint(arg, reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
					add("ast/go-pathtraversal-taint", "high", "CWE-22",
						fmt.Sprintf("Tainted HTTP input flows into %s.%s without containment check", pkg, fnName), stmt.Pos(),
						fmt.Sprintf("%s -> %s.%s(...) at L%d", prov, pkg, fnName, posLine(stmt.Pos())),
						"Clean the path, take filepath.Base or verify containment with filepath.Rel / strings.HasPrefix.")
				}
			}

			// SSRF sinks.
			if pkg == "http" && (fnName == "Get" || fnName == "Post" || fnName == "Head" || fnName == "NewRequest" || fnName == "NewRequestWithContext") {
				argIdx := 0
				if fnName == "NewRequest" && len(stmt.Args) >= 2 {
					argIdx = 1
				} else if fnName == "NewRequestWithContext" && len(stmt.Args) >= 3 {
					argIdx = 2
				}
				if argIdx < len(stmt.Args) {
					if prov := exprTaint(stmt.Args[argIdx], reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
						add("ast/go-ssrf-taint", "high", "CWE-918",
							fmt.Sprintf("Tainted HTTP input flows into http.%s URL", fnName), stmt.Pos(),
							fmt.Sprintf("%s -> http.%s(...) at L%d", prov, fnName, posLine(stmt.Pos())),
							"Validate scheme and host against an explicit allowlist and block loopback/RFC1918/link-local IPs.")
					}
				}
			}

			// Open redirect sink.
			if pkg == "http" && fnName == "Redirect" && len(stmt.Args) >= 3 && !validatedRedirectArg(stmt.Args[2], tainted, scopes, stmt.Pos()) {
				if prov := exprTaint(stmt.Args[2], reqParams, tainted, posLine(stmt.Pos()), summaries); prov != "" {
					add("ast/go-open-redirect-taint", "medium", "CWE-601",
						"Tainted HTTP input flows into http.Redirect target", stmt.Pos(),
						fmt.Sprintf("%s -> http.Redirect(...) at L%d", prov, posLine(stmt.Pos())),
						"Allow only relative paths starting with a single '/' or hosts from an explicit allowlist.")
				}
			}
		}
		return true
	})
	return out
}

func exprTaint(e ast.Expr, reqParams map[string]bool, tainted map[string]string, line int, summaries map[string]*FuncSummary) string {
	switch x := e.(type) {
	case *ast.Ident:
		if p, ok := tainted[x.Name]; ok {
			return p
		}
	case *ast.BinaryExpr:
		if p := exprTaint(x.X, reqParams, tainted, line, summaries); p != "" {
			return p
		}
		if p := exprTaint(x.Y, reqParams, tainted, line, summaries); p != "" {
			return p
		}
	case *ast.ParenExpr:
		return exprTaint(x.X, reqParams, tainted, line, summaries)
	case *ast.SelectorExpr:
		if root, ok := x.X.(*ast.Ident); ok && reqParams[root.Name] {
			switch x.Sel.Name {
			case "URL", "Header", "Body", "Form", "PostForm", "MultipartForm", "RequestURI":
				return fmt.Sprintf("%s.%s (L%d)", root.Name, x.Sel.Name, line)
			}
		}
		return exprTaint(x.X, reqParams, tainted, line, summaries)
	case *ast.CallExpr:
		if isNumericSanitizer(x) {
			return ""
		}
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if root, ok := sel.X.(*ast.Ident); ok && reqParams[root.Name] {
				switch sel.Sel.Name {
				case "FormValue", "PostFormValue", "PathValue", "Cookie", "UserAgent", "Referer":
					return fmt.Sprintf("%s.%s() (L%d)", root.Name, sel.Sel.Name, line)
				}
			}
			if p := exprTaint(sel.X, reqParams, tainted, line, summaries); p != "" {
				return p
			}
			if sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Join" || sel.Sel.Name == "NewBufferString" || sel.Sel.Name == "Clean" || sel.Sel.Name == "TrimSpace" || sel.Sel.Name == "ToLower" || sel.Sel.Name == "ToUpper" {
				for _, arg := range x.Args {
					if p := exprTaint(arg, reqParams, tainted, line, summaries); p != "" {
						return p
					}
				}
			}
		}
		if id, ok := x.Fun.(*ast.Ident); ok {
			if (id.Name == "string" || id.Name == "TrimSpace") && len(x.Args) == 1 {
				return exprTaint(x.Args[0], reqParams, tainted, line, summaries)
			}
			if sum, ok := summaries[id.Name]; ok && sum != nil {
				if sum.ReturnsRequestTaint {
					for _, arg := range x.Args {
						if aid, ok := arg.(*ast.Ident); ok && reqParams[aid.Name] {
							if sum.SourceDesc != "" {
								return sum.SourceDesc
							}
							return fmt.Sprintf("%s(%s) (L%d)", id.Name, aid.Name, line)
						}
					}
				}
				for argIdx := range sum.PassthroughParams {
					if argIdx < len(x.Args) {
						if p := exprTaint(x.Args[argIdx], reqParams, tainted, line, summaries); p != "" {
							return fmt.Sprintf("%s -> %s()", p, id.Name)
						}
					}
				}
			}
		}
	}
	return ""
}

func isPathCleanExpr(e ast.Expr, summaries map[string]*FuncSummary) bool {
	if isCallNamed(e, "filepath", "Base") || isCallNamed(e, "path", "Base") {
		return true
	}
	if c, ok := e.(*ast.CallExpr); ok {
		if id, ok := c.Fun.(*ast.Ident); ok {
			if sum, ok := summaries[id.Name]; ok && sum != nil && sum.PathCleanReturn {
				return true
			}
		}
	}
	return false
}

func isHTTPRequestType(e ast.Expr) bool {
	star, ok := e.(*ast.StarExpr)
	if !ok {
		return false
	}
	return isSelectorType(star.X, "http", "Request")
}

func isSelectorType(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg && sel.Sel.Name == name
}

func callTarget(c *ast.CallExpr) (pkg, fn string) {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	if id, ok := sel.X.(*ast.Ident); ok {
		return id.Name, sel.Sel.Name
	}
	return "", sel.Sel.Name
}

func isCallNamed(e ast.Expr, pkg, fn string) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	p, f := callTarget(c)
	return p == pkg && f == fn
}

func isNumericSanitizer(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	p, f := callTarget(c)
	return p == "strconv" && (f == "Atoi" || f == "ParseInt" || f == "ParseUint" || f == "ParseFloat" || f == "ParseBool")
}

func isSQLSink(fn string) bool {
	switch fn {
	case "Query", "QueryRow", "Exec", "QueryContext", "QueryRowContext", "ExecContext", "Raw":
		return true
	}
	return false
}

func isPathSink(pkg, fn string) bool {
	if pkg == "os" && (fn == "Open" || fn == "OpenFile" || fn == "ReadFile" || fn == "WriteFile" || fn == "Create" || fn == "Remove" || fn == "RemoveAll") {
		return true
	}
	return pkg == "http" && fn == "ServeFile"
}

func isShellDashC(args []ast.Expr) bool {
	if len(args) < 3 {
		return false
	}
	s0 := stringLit(args[0])
	s1 := stringLit(args[1])
	return (s0 == "sh" || s0 == "bash" || s0 == "/bin/sh" || s0 == "/bin/bash") && s1 == "-c"
}

func stringLit(e ast.Expr) string {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return ""
	}
	return strings.Trim(bl.Value, "`\"")
}

func blockHasPathGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if c, ok := n.(*ast.CallExpr); ok {
			p, f := callTarget(c)
			if (p == "strings" && f == "HasPrefix") || (p == "filepath" && f == "Rel") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func nameLooksSecretive(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"token", "secret", "key", "nonce", "password", "salt"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// validationScope is a range where name is a proven-safe redirect target:
// a relative path ("/x", never "//host") or a URL with an empty parsed host.
// It only suppresses the open-redirect rule, never path traversal.
type validationScope struct {
	name       string
	start, end token.Pos
}

func redirectValidation(body *ast.BlockStmt) []validationScope {
	parsed := map[string]string{} // url.Parse result var -> target var
	ast.Inspect(body, func(n ast.Node) bool {
		if stmt, ok := n.(*ast.AssignStmt); ok && len(stmt.Rhs) == 1 && len(stmt.Lhs) > 0 {
			if call, ok := unwrapParen(stmt.Rhs[0]).(*ast.CallExpr); ok && isCallNamed(call, "url", "Parse") && len(call.Args) == 1 {
				if id, ok := stmt.Lhs[0].(*ast.Ident); ok && identName(call.Args[0]) != "" {
					parsed[id.Name] = identName(call.Args[0])
				}
			}
		}
		return true
	})
	var scopes []validationScope
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.IfStmt: // if valid(target) { redirect }
			for name := range validationNames(node.Cond, parsed, true) {
				scopes = append(scopes, validationScope{name, node.Body.Pos(), node.Body.End()})
			}
		case *ast.BlockStmt: // if !valid(target) { return }; redirect
			for _, stmt := range node.List {
				if ifStmt, ok := stmt.(*ast.IfStmt); ok && blockReturns(ifStmt.Body) {
					for name := range validationNames(ifStmt.Cond, parsed, false) {
						scopes = append(scopes, validationScope{name, ifStmt.End(), node.End()})
					}
				}
			}
		}
		return true
	})
	return scopes
}

func blockReturns(block *ast.BlockStmt) bool {
	for _, stmt := range block.List {
		if _, ok := stmt.(*ast.ReturnStmt); ok {
			return true
		}
	}
	return false
}

// validationNames returns targets proven safe when cond has the given
// truth value: relative-path checks joined by && (or their De Morgan
// form under ||), and u.Host == "" / != "" for u from url.Parse(target).
func validationNames(cond ast.Expr, parsed map[string]string, positive bool) map[string]bool {
	switch e := unwrapParen(cond).(type) {
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			return validationNames(e.X, parsed, !positive)
		}
	case *ast.BinaryExpr:
		op := token.LOR
		if positive {
			op = token.LAND
		}
		if e.Op == op {
			names := relativeValidation(flattenCond(e, op), !positive)
			for _, part := range flattenCond(e, op) {
				for name := range validationNames(part, parsed, positive) {
					names[name] = true
				}
			}
			return names
		}
		if name, empty, ok := hostValidation(e, parsed); ok && empty == positive {
			return map[string]bool{name: true}
		}
	}
	return map[string]bool{}
}

func flattenCond(expr ast.Expr, op token.Token) []ast.Expr {
	if e, ok := unwrapParen(expr).(*ast.BinaryExpr); ok && e.Op == op {
		return append(flattenCond(e.X, op), flattenCond(e.Y, op)...)
	}
	return []ast.Expr{expr}
}

// relativeValidation needs both halves: "/" alone admits "//evil.example"
// and rejecting "//" alone admits "https://evil.example".
func relativeValidation(parts []ast.Expr, negative bool) map[string]bool {
	slash, doubleSlash := map[string]bool{}, map[string]bool{}
	for _, part := range parts {
		target, prefix, negated, ok := hasPrefixCall(part)
		if !ok {
			continue
		}
		switch {
		case prefix == "/" && negated == negative:
			slash[target] = true
		case prefix == "//" && negated != negative:
			doubleSlash[target] = true
		}
	}
	names := map[string]bool{}
	for target := range slash {
		if doubleSlash[target] {
			names[target] = true
		}
	}
	return names
}

func hasPrefixCall(expr ast.Expr) (target, prefix string, negated, ok bool) {
	if e, isUnary := unwrapParen(expr).(*ast.UnaryExpr); isUnary && e.Op == token.NOT {
		target, prefix, negated, ok = hasPrefixCall(e.X)
		return target, prefix, !negated, ok
	}
	call, isCall := unwrapParen(expr).(*ast.CallExpr)
	if !isCall || len(call.Args) != 2 || !isCallNamed(call, "strings", "HasPrefix") {
		return "", "", false, false
	}
	target, prefix = identName(call.Args[0]), stringLit(call.Args[1])
	return target, prefix, false, target != "" && prefix != ""
}

func hostValidation(e *ast.BinaryExpr, parsed map[string]string) (string, bool, bool) {
	if e.Op != token.EQL && e.Op != token.NEQ {
		return "", false, false
	}
	for _, pair := range [][2]ast.Expr{{e.X, e.Y}, {e.Y, e.X}} {
		sel, ok := unwrapParen(pair[0]).(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Host" || !isEmptyStringLit(pair[1]) {
			continue
		}
		if id, ok := sel.X.(*ast.Ident); ok && parsed[id.Name] != "" {
			return parsed[id.Name], e.Op == token.EQL, true
		}
	}
	return "", false, false
}

func validatedRedirectArg(arg ast.Expr, tainted map[string]string, scopes []validationScope, pos token.Pos) bool {
	names := map[string]bool{}
	ast.Inspect(arg, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && tainted[id.Name] != "" {
			names[id.Name] = true
		}
		return true
	})
	if len(names) == 0 {
		return false
	}
	for name := range names {
		validated := false
		for _, scope := range scopes {
			if scope.name == name && pos >= scope.start && pos <= scope.end {
				validated = true
			}
		}
		if !validated {
			return false
		}
	}
	return true
}

func validatedParamRedirectArg(arg ast.Expr, paramTainted map[string]int, scopes []validationScope, pos token.Pos) bool {
	names := make(map[string]string, len(paramTainted))
	for name := range paramTainted {
		names[name] = "param"
	}
	return validatedRedirectArg(arg, names, scopes, pos)
}

func identName(expr ast.Expr) string {
	if id, ok := unwrapParen(expr).(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func unwrapParen(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}

func isEmptyStringLit(expr ast.Expr) bool {
	lit, ok := unwrapParen(expr).(*ast.BasicLit)
	return ok && lit.Kind == token.STRING && (lit.Value == "\"\"" || lit.Value == "``")
}
