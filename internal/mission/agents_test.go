// Tệp agents_test.go kiểm thử đối kháng backend mission (C3/C4): prompt không bao giờ nằm trong argv của agent dựng sẵn, script .cmd/.bat không nhận {prompt}, mã mission chặn path traversal.
package mission

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBuiltinBackendsSendPromptOnStdin kiểm tra argv của Claude/Codex không chứa nội dung prompt (prompt có thể chứa văn bản do agent sinh ra).
func TestBuiltinBackendsSendPromptOnStdin(t *testing.T) {
	prompt := `do it "&echo INJECTED&"`
	for _, b := range []Backend{NewClaudeBackend("claude", PermissionSafe), NewCodexBackend("codex", PermissionBypass)} {
		cb := b.(*commandBackend)
		args := strings.Join(cb.build("C:/proj", prompt, "out.txt"), " ")
		if strings.Contains(args, "INJECTED") || cb.promptArg {
			t.Errorf("%s puts the prompt in argv: %s", b.Name(), args)
		}
	}
}

// TestBatchScriptRefusesPromptArgument kiểm tra agent tùy chỉnh là .cmd/.bat không được nhận {prompt} qua argv (cmd.exe sẽ diễn giải).
func TestBatchScriptRefusesPromptArgument(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd.exe argument interpretation is Windows-specific")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned.txt")
	script := filepath.Join(dir, "agent.cmd")
	if err := os.WriteFile(script, []byte("@echo off\r\necho %*\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	b := &commandBackend{name: "custom", bin: script, promptArg: true, build: func(_, prompt, _ string) []string { return []string{prompt} }}
	_, err := b.Run(context.Background(), dir, `x" & echo hacked > "`+marker+`" & "`, nil)
	if err == nil || !strings.Contains(err.Error(), ".cmd/.bat") {
		t.Fatalf("expected refusal, got %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatalf("injected command executed")
	}
}

// TestMissionIDRejectsTraversal kiểm tra Load từ chối mã mission không đúng khuôn dạng (chặn ../../ đọc mission.json giả).
func TestMissionIDRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"../../work", `..\x`, "261214-230000/../../a", ""} {
		if _, err := Load(root, id); err == nil {
			t.Errorf("Load(%q) must fail", id)
		}
	}
	if err := ValidID("261214-230000"); err != nil {
		t.Errorf("valid id rejected: %v", err)
	}
	m := &Mission{ID: "261214-230000", Root: root, Permission: "yolo", Status: StatusPlanned}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	got, err := Load(root, m.ID)
	if err != nil || got.Permission != PermissionSafe {
		t.Fatalf("unknown permission must fall back to safe, got %+v err=%v", got, err)
	}
}
