package goast

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

// AnalyzeFile parses Go source code with go/parser and runs intra-procedural
// taint analysis plus structural hardening checks. Test files (*_test.go) are
// skipped so local mock servers and test fixtures do not produce noise.
func AnalyzeFile(target, src string) []evidence.Finding {
	if strings.HasSuffix(strings.ToLower(target), "_test.go") {
		return nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, target, src, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}

	usesMathRand := false
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if p == "math/rand" || p == "math/rand/v2" {
			usesMathRand = true
			break
		}
	}

	var out []evidence.Finding
	ast.Inspect(file, func(n ast.Node) bool {
		switch fn := n.(type) {
		case *ast.FuncDecl:
			if fn.Body != nil {
				out = append(out, analyzeFunc(target, fset, fn.Name.Name, fn.Type, fn.Body, usesMathRand)...)
			}
			return false
		case *ast.FuncLit:
			if fn.Body != nil {
				out = append(out, analyzeFunc(target, fset, "", fn.Type, fn.Body, usesMathRand)...)
			}
			return false
		}
		return true
	})
	return out
}

func analyzeFunc(target string, fset *token.FileSet, name string, ftype *ast.FuncType, body *ast.BlockStmt, usesMathRand bool) []evidence.Finding {
	// Identify *http.Request parameter names.
	reqParams := make(map[string]bool)
	if ftype != nil && ftype.Params != nil {
		for _, field := range ftype.Params.List {
			if isHTTPRequestType(field.Type) {
				for _, ident := range field.Names {
					reqParams[ident.Name] = true
				}
			}
		}
	}

	hasPathGuard := blockHasPathGuard(body)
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
				// Numeric sanitizer clears taint.
				if isNumericSanitizer(rhs) {
					delete(tainted, lhsIdent.Name)
					delete(pathClean, lhsIdent.Name)
					continue
				}
				// filepath.Base clears path-traversal risk.
				if isCallNamed(rhs, "filepath", "Base") || isCallNamed(rhs, "path", "Base") {
					pathClean[lhsIdent.Name] = true
				}
				if prov := exprTaint(rhs, reqParams, tainted, posLine(rhs.Pos())); prov != "" {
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
				if prov := exprTaint(stmt.Args[argIdx], reqParams, tainted, posLine(stmt.Pos())); prov != "" {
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
				if prov := exprTaint(cmdArg, reqParams, tainted, posLine(stmt.Pos())); prov != "" {
					add("ast/go-cmdi-taint", "critical", "CWE-78",
						"Tainted HTTP input flows into exec."+fnName+" executable", stmt.Pos(),
						fmt.Sprintf("%s -> exec.%s(...) at L%d", prov, fnName, posLine(stmt.Pos())),
						"Allowlist executable names and pass arguments as separate slice elements.")
				} else if isShellDashC(stmt.Args[argIdx:]) && len(stmt.Args) > argIdx+2 {
					if prov := exprTaint(stmt.Args[argIdx+2], reqParams, tainted, posLine(stmt.Pos())); prov != "" {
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
				if isCallNamed(arg, "filepath", "Base") || isCallNamed(arg, "path", "Base") {
					break
				}
				if prov := exprTaint(arg, reqParams, tainted, posLine(stmt.Pos())); prov != "" {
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
					if prov := exprTaint(stmt.Args[argIdx], reqParams, tainted, posLine(stmt.Pos())); prov != "" {
						add("ast/go-ssrf-taint", "high", "CWE-918",
							fmt.Sprintf("Tainted HTTP input flows into http.%s URL", fnName), stmt.Pos(),
							fmt.Sprintf("%s -> http.%s(...) at L%d", prov, fnName, posLine(stmt.Pos())),
							"Validate scheme and host against an explicit allowlist and block loopback/RFC1918/link-local IPs.")
					}
				}
			}

			// Open redirect sink.
			if pkg == "http" && fnName == "Redirect" && len(stmt.Args) >= 3 {
				if prov := exprTaint(stmt.Args[2], reqParams, tainted, posLine(stmt.Pos())); prov != "" {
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

func exprTaint(e ast.Expr, reqParams map[string]bool, tainted map[string]string, line int) string {
	switch x := e.(type) {
	case *ast.Ident:
		if p, ok := tainted[x.Name]; ok {
			return p
		}
	case *ast.BinaryExpr:
		if p := exprTaint(x.X, reqParams, tainted, line); p != "" {
			return p
		}
		if p := exprTaint(x.Y, reqParams, tainted, line); p != "" {
			return p
		}
	case *ast.ParenExpr:
		return exprTaint(x.X, reqParams, tainted, line)
	case *ast.SelectorExpr:
		if root, ok := x.X.(*ast.Ident); ok && reqParams[root.Name] {
			switch x.Sel.Name {
			case "URL", "Header", "Body", "Form", "PostForm", "MultipartForm", "RequestURI":
				return fmt.Sprintf("%s.%s (L%d)", root.Name, x.Sel.Name, line)
			}
		}
		return exprTaint(x.X, reqParams, tainted, line)
	case *ast.CallExpr:
		if isNumericSanitizer(x) {
			return ""
		}
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			// Direct *http.Request methods.
			if root, ok := sel.X.(*ast.Ident); ok && reqParams[root.Name] {
				switch sel.Sel.Name {
				case "FormValue", "PostFormValue", "PathValue", "Cookie", "UserAgent", "Referer":
					return fmt.Sprintf("%s.%s() (L%d)", root.Name, sel.Sel.Name, line)
				}
			}
			// Chained r.URL.Query().Get(...) / r.Header.Get(...)
			if p := exprTaint(sel.X, reqParams, tainted, line); p != "" {
				return p
			}
			if sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Join" || sel.Sel.Name == "NewBufferString" || sel.Sel.Name == "Clean" {
				for _, arg := range x.Args {
					if p := exprTaint(arg, reqParams, tainted, line); p != "" {
						return p
					}
				}
			}
		}
		// string(tainted) conversion.
		if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "string" || id.Name == "TrimSpace") && len(x.Args) == 1 {
			return exprTaint(x.Args[0], reqParams, tainted, line)
		}
	}
	return ""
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
