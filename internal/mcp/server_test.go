// Tệp server_test.go kiểm thử giao thức JSON-RPC 2.0 của máy chủ MCP Sen-VN (initialize, tools/list, tools/call và lỗi).
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestMCPServerInitializeListAndCall xác minh máy chủ MCP trả phản hồi chuẩn cho initialize, tools/list, tools/call (thành công & lỗi) và bỏ qua notification.
func TestMCPServerInitializeListAndCall(t *testing.T) {
	srv := NewServer("1.8.1", []ToolDef{
		{
			Name:        "sen_echo",
			Description: "Echo input",
			Handler: func(args map[string]any) (string, error) {
				if v, _ := args["fail"].(bool); v {
					return "", errors.New("boom")
				}
				return "hello:" + args["msg"].(string), nil
			},
		},
	})

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sen_echo","arguments":{"msg":"sen"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sen_echo","arguments":{"fail":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"unknown/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	var r3 map[string]any
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	res3 := r3["result"].(map[string]any)
	content3 := res3["content"].([]any)[0].(map[string]any)
	if content3["text"] != "hello:sen" {
		t.Fatalf("unexpected tool output: %+v", r3)
	}

	var r4 map[string]any
	_ = json.Unmarshal([]byte(lines[3]), &r4)
	if r4["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected isError=true for failing tool call, got: %+v", r4)
	}

	var r5 map[string]any
	_ = json.Unmarshal([]byte(lines[4]), &r5)
	if r5["error"] == nil {
		t.Fatalf("expected JSON-RPC error for unknown method, got: %+v", r5)
	}
}
