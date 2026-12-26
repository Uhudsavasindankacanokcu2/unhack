package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/codeaudit"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/demo"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/depsaudit"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
	"github.com/Uhudsavasindankacanokcu2/unhack/internal/httpcheck"
)

// Server implements a zero-dependency stdio JSON-RPC 2.0 MCP server exposing
// unhack's deterministic defensive security verification tools.
type Server struct {
	Version string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// Serve reads newline-delimited JSON-RPC requests from in and writes replies to out.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		resp := s.HandleLine(line)
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// HandleLine processes a single JSON-RPC 2.0 request and returns a response map
// (or nil for notifications).
func (s *Server) HandleLine(line []byte) map[string]any {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "parse error"},
		}
	}

	switch req.Method {
	case "notifications/initialized":
		return nil
	case "initialize":
		return okResp(req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "unhack",
				"version": s.Version,
			},
		})
	case "ping":
		return okResp(req.ID, map[string]any{})
	case "tools/list":
		return okResp(req.ID, map[string]any{"tools": toolDefs()})
	case "tools/call":
		return s.handleToolCall(req.ID, req.Params)
	default:
		if req.ID == nil {
			return nil
		}
		return errResp(req.ID, -32601, fmt.Sprintf("unknown method %q", req.Method))
	}
}

func (s *Server) handleToolCall(id any, rawParams json.RawMessage) map[string]any {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return errResp(id, -32602, "invalid params")
	}
	strArg := func(k string) string {
		if v, ok := p.Arguments[k].(string); ok {
			return v
		}
		return ""
	}

	switch p.Name {
	case "unhack_audit_code":
		path := strArg("path")
		if path == "" {
			path = "."
		}
		findings, err := codeaudit.ScanDir(path)
		if err != nil {
			return toolErr(id, err.Error())
		}
		staged, _ := p.Arguments["staged"].(bool)
		diffRef := strArg("git_diff")
		if staged || diffRef != "" {
			changed, cerr := codeaudit.ChangedFiles(path, staged, diffRef)
			if cerr != nil {
				return toolErr(id, cerr.Error())
			}
			findings = codeaudit.FilterFindings(findings, changed)
		}
		return toolJSON(id, evidence.BuildBundle(s.Version, path, findings))

	case "unhack_audit_deps":
		path := strArg("path")
		if path == "" {
			path = "."
		}
		findings, err := depsaudit.ScanDir(path)
		if err != nil {
			return toolErr(id, err.Error())
		}
		if online, _ := p.Arguments["online_osv"].(bool); online {
			if pkgs, perr := depsaudit.ExtractPackages(path); perr == nil && len(pkgs) > 0 {
				if of, oerr := depsaudit.QueryOSV(pkgs, ""); oerr == nil {
					findings = append(findings, of...)
				}
			}
		}
		return toolJSON(id, evidence.BuildBundle(s.Version, path, findings))

	case "unhack_check_http":
		targetURL := strArg("url")
		if targetURL == "" {
			return toolErr(id, "url is required")
		}
		findings, err := httpcheck.Check(targetURL, httpcheck.Options{AuthHeader: strArg("auth_header")})
		if err != nil {
			return toolErr(id, err.Error())
		}
		return toolJSON(id, evidence.BuildBundle(s.Version, targetURL, findings))

	case "unhack_verify_fix":
		basePath := strArg("baseline_path")
		path := strArg("path")
		if basePath == "" || path == "" {
			return toolErr(id, "baseline_path and path are required")
		}
		base, err := evidence.Load(basePath)
		if err != nil {
			return toolErr(id, err.Error())
		}
		cf, err := codeaudit.ScanDir(path)
		if err != nil {
			return toolErr(id, err.Error())
		}
		df, _ := depsaudit.ScanDir(path)
		all := append(cf, df...)
		if u := strArg("url"); u != "" {
			hf, herr := httpcheck.Check(u, httpcheck.Options{})
			if herr != nil {
				return toolErr(id, herr.Error())
			}
			all = append(all, hf...)
		}
		cur := evidence.BuildBundle(s.Version, path, all)
		return toolJSON(id, evidence.Verify(base, cur))

	case "unhack_run_demo":
		res, err := demo.Run(s.Version)
		if err != nil {
			return toolErr(id, err.Error())
		}
		return toolJSON(id, res)

	default:
		return errResp(id, -32602, fmt.Sprintf("unknown tool %q", p.Name))
	}
}

func toolDefs() []map[string]any {
	return []map[string]any{
		{
			"name":        "unhack_audit_code",
			"description": "Scan a directory or file for deterministic security vulnerabilities (Go AST taint, JS/Python taint, JWT ParseUnverified, secrets, GHA injection, Docker curl|sh) and return a receipt-hashed Evidence Bundle. Supports inline `unhack:ignore <rule> <reason>` and incremental git diff filtering.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string", "description": "Directory or file path"},
					"staged":   map[string]any{"type": "boolean", "description": "Limit findings to git staged files"},
					"git_diff": map[string]any{"type": "string", "description": "Limit findings to files changed relative to this git ref"},
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "unhack_audit_deps",
			"description": "Audit package.json, requirements.txt, and GitHub Actions workflows for risky install scripts, unpinned actions, plaintext HTTP deps, wildcard versions, and optional OSV.dev batch advisories.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Repository path"},
					"online_osv": map[string]any{"type": "boolean", "description": "Query api.osv.dev/v1/querybatch for pinned lockfile packages"},
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "unhack_check_http",
			"description": "Run strictly local/RFC1918 read-only HTTP security checks (missing headers, CORS origin reflection, cookie flags, exposed /.env & /.git/HEAD, optional JWT alg=none check).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url":         map[string]any{"type": "string", "description": "Local loopback or private RFC1918 URL"},
					"auth_header": map[string]any{"type": "string", "description": "Optional Authorization header"},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "unhack_verify_fix",
			"description": "Re-run code, dependency, and optional local HTTP checks and compare against a saved baseline Evidence Bundle to prove findings are VERIFIED_FIXED with zero regressions.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"baseline_path": map[string]any{"type": "string"},
					"path":          map[string]any{"type": "string"},
					"url":           map[string]any{"type": "string"},
				},
				"required": []string{"baseline_path", "path"},
			},
		},
		{
			"name":        "unhack_run_demo",
			"description": "Run a self-contained local proof-of-fix demonstration (vulnerable sandbox -> evidence receipt -> patch -> VERIFIED_FIXED).",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}

func okResp(id any, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func errResp(id any, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}

func toolJSON(id any, payload any) map[string]any {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return okResp(id, map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
	})
}

func toolErr(id any, msg string) map[string]any {
	return okResp(id, map[string]any{
		"isError": true,
		"content": []map[string]any{{"type": "text", "text": msg}},
	})
}
