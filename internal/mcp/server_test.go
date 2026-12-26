package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPServerHandshakeAndTools(t *testing.T) {
	s := &Server{Version: "1.0.0"}
	initResp := s.HandleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if initResp["error"] != nil {
		t.Fatalf("initialize error: %+v", initResp)
	}
	if s.HandleLine([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)) != nil {
		t.Fatalf("notification must not return response")
	}
	listResp := s.HandleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	raw, _ := json.Marshal(listResp)
	if !strings.Contains(string(raw), "unhack_verify_fix") || !strings.Contains(string(raw), "unhack_run_demo") {
		t.Fatalf("missing expected MCP tools: %s", raw)
	}
	demoResp := s.HandleLine([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unhack_run_demo","arguments":{}}}`))
	draw, _ := json.Marshal(demoResp)
	if !strings.Contains(string(draw), "VERIFIED_FIXED") {
		t.Fatalf("demo tool failed: %s", draw)
	}
}
