// Tệp commands_mcp.go khởi chạy máy chủ MCP nhẹ (`sen mcp`) trên stdin/stdout, chỉ phơi bày các công cụ đọc/quy trình an toàn (không phơi bày cờ quản trị chỉ dành cho người).
package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/mcp"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// cmdMCP khởi động máy chủ JSON-RPC 2.0 MCP trên stdin/stdout (không in banner phiên bản ra stdout để giữ luồng JSON thuần).
func cmdMCP(cwd string, stdin io.Reader, stdout io.Writer) error {
	// Bước 1: Tạo trình chạy nội bộ chuyển tiếp từng lệnh MCP sang RunInDir với bộ đệm stdout/stderr tách biệt.
	runSub := func(project string, argv ...string) (string, error) {
		effDir := cwd
		if strings.TrimSpace(project) != "" {
			effDir = strings.TrimSpace(project)
		}
		var outBuf, errBuf bytes.Buffer
		code := RunInDir(effDir, argv, strings.NewReader(""), &outBuf, &errBuf)
		if code != 0 {
			msg := strings.TrimSpace(errBuf.String())
			if msg == "" {
				msg = strings.TrimSpace(outBuf.String())
			}
			return "", fmt.Errorf("%s", msg)
		}
		return outBuf.String(), nil
	}

	// Bước 2: Đăng ký nhóm công cụ đọc & chẩn đoán an toàn (brief, status, doctor).
	tools := []mcp.ToolDef{
		{
			Name:        "sen_brief",
			Description: "Get concise Sen-VN project status, open tasks, rules, and pending requirements.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"project": map[string]any{"type": "string"}}},
			Handler: func(args map[string]any) (string, error) {
				return runSub(strArg(args, "project"), "brief")
			},
		},
		{
			Name:        "sen_status",
			Description: "Inspect Sen-VN ledger status, tasks, requirements, and deferred decisions.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"project": map[string]any{"type": "string"}, "decisions": map[string]any{"type": "boolean"}}},
			Handler: func(args map[string]any) (string, error) {
				argv := []string{"status"}
				if b, _ := args["decisions"].(bool); b {
					argv = append(argv, "--decisions")
				}
				return runSub(strArg(args, "project"), argv...)
			},
		},
		{
			Name:        "sen_doctor",
			Description: "Run Sen-VN health diagnostics (binary, PATH, HMAC keys, hooks, tamper log, archive).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"project": map[string]any{"type": "string"}}},
			Handler: func(args map[string]any) (string, error) {
				return runSub(strArg(args, "project"), "doctor")
			},
		},
		// Bước 3: Đăng ký nhóm công cụ quy trình chuẩn (intake, begin, undo, archive_list — không bao giờ phơi bày cờ quản trị chỉ dành cho người).
		{
			Name:        "sen_intake",
			Description: "Record a user requirement verbatim into the Sen-VN ledger.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"quote", "req"},
				"properties": map[string]any{
					"project": map[string]any{"type": "string"},
					"quote":   map[string]any{"type": "string"},
					"req":     map[string]any{"type": "string"},
					"bugfix":  map[string]any{"type": "boolean"},
				},
			},
			Handler: func(args map[string]any) (string, error) {
				argv := []string{"intake", "--quote", strArg(args, "quote"), "--req", strArg(args, "req")}
				if b, _ := args["bugfix"].(bool); b {
					argv = append(argv, "--bugfix")
				}
				return runSub(strArg(args, "project"), argv...)
			},
		},
		{
			Name:        "sen_begin",
			Description: "Open a Sen-VN task with declared requirement IDs and exact comma-separated scope files.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "reqs", "files"},
				"properties": map[string]any{
					"project": map[string]any{"type": "string"},
					"task_id": map[string]any{"type": "string"},
					"reqs":    map[string]any{"type": "string"},
					"files":   map[string]any{"type": "string"},
					"kind":    map[string]any{"type": "string"},
				},
			},
			Handler: func(args map[string]any) (string, error) {
				argv := []string{"begin", strArg(args, "task_id"), "--reqs", strArg(args, "reqs"), "--files", strArg(args, "files")}
				if k := strArg(args, "kind"); k != "" {
					argv = append(argv, "--kind", k)
				}
				return runSub(strArg(args, "project"), argv...)
			},
		},
		{
			Name:        "sen_undo",
			Description: "Roll back an open Sen-VN task byte-for-byte to its pre-edit snapshot.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"project": map[string]any{"type": "string"}, "task_id": map[string]any{"type": "string"}}},
			Handler: func(args map[string]any) (string, error) {
				argv := []string{"undo"}
				if tid := strArg(args, "task_id"); tid != "" {
					argv = append(argv, tid)
				}
				return runSub(strArg(args, "project"), argv...)
			},
		},
		{
			Name:        "sen_archive_list",
			Description: "List archived .senchat.md conversation backups and cloud sync status.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Handler: func(_ map[string]any) (string, error) {
				return runSub("", "archive", "list")
			},
		},
	}

	// Bước 4: Khởi động vòng đọc/ghi JSON-RPC 2.0 trên stdin/stdout.
	srv := mcp.NewServer(workspace.CurrentVersion, tools)
	return srv.Serve(stdin, stdout)
}

// strArg đọc giá trị chuỗi an toàn từ bản đồ đối số JSON của công cụ MCP.
func strArg(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}
