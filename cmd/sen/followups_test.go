// Tệp followups_test.go kiểm thử lệnh `sen status --set-timeout` (ghi timeout đã ký, giới hạn biên) và cổng quản trị fail-closed khi cấu hình ký hoặc khóa OS không xác minh được.
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// initFollowupProject khởi tạo dự án tạm, ép trạng thái không có terminal (như agent) và dọn khóa OS khi kết thúc.
func initFollowupProject(t *testing.T) string {
	t.Helper()
	prev := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = prev })
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := RunInDir(dir, []string{"init"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("sen init failed (code=%d): %s %s", code, out.String(), errBuf.String())
	}
	if p, err := workspace.ProjectHMACKeyPath(dir); err == nil {
		t.Cleanup(func() { _ = os.Remove(p) })
	}
	return dir
}

// TestSetTimeoutWritesSignedConfigAndRejectsOutOfRange xác minh --set-timeout ghi giá trị mới vào cấu hình vẫn xác minh được và từ chối giá trị ngoài 30..7200.
func TestSetTimeoutWritesSignedConfigAndRejectsOutOfRange(t *testing.T) {
	dir := initFollowupProject(t)
	var out, errBuf bytes.Buffer
	if code := RunInDir(dir, []string{"status", "--set-timeout", "1200"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected --set-timeout 1200 to succeed, got code=%d: %s %s", code, out.String(), errBuf.String())
	}
	cfg, exists, err := workspace.VerifySignedConfig(dir)
	if err != nil || !exists || cfg == nil || cfg.TimeoutSeconds != 1200 {
		t.Fatalf("expected signed config with timeout 1200, got cfg=%+v exists=%v err=%v", cfg, exists, err)
	}
	for _, bad := range []string{"5", "29", "7201", "-1", "0"} {
		out.Reset()
		errBuf.Reset()
		if code := RunInDir(dir, []string{"status", "--set-timeout=" + bad}, nil, &out, &errBuf); code == 0 {
			t.Fatalf("expected --set-timeout=%s to be rejected", bad)
		}
	}
	if cfg, _, _ := workspace.VerifySignedConfig(dir); cfg == nil || cfg.TimeoutSeconds != 1200 {
		t.Fatalf("rejected values must not change the signed timeout, got %+v", cfg)
	}
}

// TestGovernanceGateFailsClosedOnTamperedConfig xác minh cấu hình ký bị sửa tay khiến lệnh quản trị không terminal bị từ chối (không coi là tự hành tắt).
func TestGovernanceGateFailsClosedOnTamperedConfig(t *testing.T) {
	dir := initFollowupProject(t)
	if err := enforceHumanGate(dir, "status", []string{"--set-timeout", "600"}); err != nil {
		t.Fatalf("verified config with autonomy off should allow the governance command, got %v", err)
	}
	cfgPath := filepath.Join(dir, ".sen", "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(raw), "{", "{\n  \"timeout_seconds\": 9999,", 1)
	if err := os.WriteFile(cfgPath, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--set-timeout", "600"}, {"--rekey-hmac"}, {"--approve"}} {
		err := enforceHumanGate(dir, "status", args)
		// --rekey-hmac bị cổng terminal chặn trước; các cờ quản trị khác bị chặn bởi cổng fail-closed.
		if err == nil || !(strings.Contains(err.Error(), "cannot be verified") || strings.Contains(err.Error(), "interactive terminal")) {
			t.Fatalf("expected fail-closed refusal for status %v on tampered config, got %v", args, err)
		}
	}
	// Lệnh thường (không phải cờ quản trị) vẫn chạy được để người dùng xem trạng thái.
	if err := enforceHumanGate(dir, "status", nil); err != nil {
		t.Fatalf("plain status must not be gated, got %v", err)
	}
	// Người dùng thật ở terminal vẫn được phép tự xử lý.
	stdinIsTerminal = func() bool { return true }
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err != nil {
		t.Fatalf("interactive human must still be allowed, got %v", err)
	}
}

// TestGovernanceGateLegacyConfigNeedsKey xác minh cấu hình kiểu cũ thiếu config.hmac chỉ được --rekey-hmac từ terminal của người dùng (agent bị từ chối), và bị từ chối khi khóa OS đã bị xóa.
func TestGovernanceGateLegacyConfigNeedsKey(t *testing.T) {
	dir := initFollowupProject(t)
	if err := os.Remove(filepath.Join(dir, ".sen", "config.hmac")); err != nil {
		t.Fatal(err)
	}
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err == nil {
		t.Fatalf("legacy rekey without a terminal must be refused (agent could re-sign a forged config)")
	}
	stdinIsTerminal = func() bool { return true }
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err != nil {
		t.Fatalf("legacy config with intact key should allow --rekey-hmac from a human terminal, got %v", err)
	}
	stdinIsTerminal = func() bool { return false }
	keyPath, err := workspace.ProjectHMACKeyPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := enforceHumanGate(dir, "status", []string{"--rekey-hmac"}); err == nil {
		t.Fatalf("expected fail-closed refusal when both config.hmac and the OS key are gone")
	}
}

// TestGovernanceGateFailsClosedFromParentProject xác minh dự án con trong cùng kho git cũng bị chặn khi cấu hình ký của dự án cha bị sửa.
func TestGovernanceGateFailsClosedFromParentProject(t *testing.T) {
	parent := initFollowupProject(t)
	if err := os.MkdirAll(filepath.Join(parent, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(parent, "app")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, ".sen", "config.hmac"), []byte("00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := enforceHumanGate(child, "status", []string{"--set-timeout", "600"}); err == nil {
		t.Fatalf("expected refusal in a child directory when the parent signed config is broken")
	}
}
