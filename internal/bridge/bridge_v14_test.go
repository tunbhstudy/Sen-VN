// Tệp bridge_v14_test.go kiểm thử các cổng xác nhận governance mới v1.4.0 và ngoại lệ thư mục artifact Antigravity.
package bridge_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// invokeBridgeHook gọi trực tiếp HandleAntigravityHookWithEvent với payload JSON cho sự kiện kiểm thử.
func invokeBridgeHook(t *testing.T, st *storage.Store, root, event string, payload map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := bridge.HandleAntigravityHookWithEvent(st, root, event, bytes.NewReader(raw), &out); err != nil {
		t.Fatalf("hook %s failed: %v", event, err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode hook response %q: %v", out.String(), err)
	}
	return resp
}

// TestPreToolUse_ForceAskOnNewGovernanceFlags xác minh 5 cờ quản trị mới v1.4.0 đều bắt buộc force_ask ở PreToolUse.
func TestPreToolUse_ForceAskOnNewGovernanceFlags(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	commands := []string{
		`sen status --rekey-hmac`,
		`sen verify T1 --skip-seo -- go test ./...`,
		`sen verify T1 --skip-comments -- go test ./...`,
		`sen done --skip-seo`,
		`sen done --skip-comments`,
		`sen status --approve-auto-push-main`,
		`sen done --push --allow-main`,
	}
	for _, cmdLine := range commands {
		resp := invokeBridgeHook(t, st, root, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           root,
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": cmdLine},
			},
		})
		if resp["decision"] != "force_ask" {
			t.Errorf("command %q: expected decision=force_ask, got %+v", cmdLine, resp)
		}
	}
}

// TestPreToolUse_AllowsAntigravityBrainArtifactAndBlocksOtherOutsidePaths xác minh cho phép ghi artifact Antigravity nhưng vẫn chặn vượt thư mục khác.
func TestPreToolUse_AllowsAntigravityBrainArtifactAndBlocksOtherOutsidePaths(t *testing.T) {
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		t.Skip("UserHomeDir unavailable")
	}

	// 1. Ghi tệp kế hoạch bên trong ~/.gemini/antigravity/brain/<conv>/ được phép kể cả khi workspace nằm ổ đĩa khác.
	brainFile := filepath.Join(home, ".gemini", "antigravity", "brain", "conv-123", "implementation_plan.md")
	respAllow := invokeBridgeHook(t, st, root, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           root,
		"toolCall": map[string]any{
			"name": "write_file",
			"args": map[string]any{"Path": brainFile},
		},
	})
	if respAllow["decision"] != "allow" {
		t.Fatalf("expected Antigravity brain artifact path allowed, got %+v", respAllow)
	}

	// 2. Đường dẫn ngoài workspace không thuộc brain/ và đường dẫn lợi dụng .. thoát khỏi brain/ vẫn bị deny.
	blockedPaths := []string{
		filepath.Join(home, ".gemini", "config", "hooks.json"),
		filepath.Join(home, ".gemini", "antigravity", "brain", "..", "config", "hooks.json"),
		filepath.Join(home, ".gemini", "antigravity", "brain", "conv-123", ".sen", "state.db"),
	}
	for _, bp := range blockedPaths {
		respDeny := invokeBridgeHook(t, st, root, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           root,
			"toolCall": map[string]any{
				"name": "write_file",
				"args": map[string]any{"Path": bp},
			},
		})
		if respDeny["decision"] != "deny" {
			t.Errorf("path %q: expected fail-closed deny, got %+v", bp, respDeny)
		}
	}
}
