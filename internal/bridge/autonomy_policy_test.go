// Tệp autonomy_policy_test.go kiểm thử chính sách tự hành trên hook đa Harness: hoãn nhóm quan trọng (không chặn chờ), tự cho phép phần còn lại, chống AI tự duyệt và che bí mật trong hàng chờ.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
)

// claudeShellPayload dựng payload PreToolUse của Claude Code cho công cụ PowerShell.
func claudeShellPayload(root, cmd string) string {
	return `{"session_id":"s","hook_event_name":"PreToolUse","cwd":` + jsonQuote(root) + `,"tool_name":"PowerShell","tool_input":{"command":` + jsonQuote(cmd) + `}}`
}

// reasonOf trích permissionDecisionReason trong hookSpecificOutput.
func reasonOf(resp map[string]any) string {
	hso, _ := resp["hookSpecificOutput"].(map[string]any)
	s, _ := hso["permissionDecisionReason"].(string)
	return s
}

// TestAutonomyDefersCriticalNeverBlocksAndHonorsApproval kiểm tra vòng đời: hoãn -> idempotent -> người dùng duyệt -> cho qua; từ chối -> chặn vĩnh viễn.
func TestAutonomyDefersCriticalNeverBlocksAndHonorsApproval(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "on")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)

	migrate := claudeShellPayload(root, "npx prisma migrate reset --force")
	first := runHarnessHook(t, root, "PreToolUse", "claude", migrate)
	if permissionOf(first) != "deny" || !strings.Contains(reasonOf(first), "Deferred D-1") || !strings.Contains(reasonOf(first), "Do NOT retry") {
		t.Fatalf("critical DB command must be deferred (deny, never ask), got %+v", first)
	}
	second := runHarnessHook(t, root, "PreToolUse", "claude", migrate)
	if !strings.Contains(reasonOf(second), "D-1") {
		t.Fatalf("retry must map to the same D-1, got %+v", second)
	}
	q, _ := autonomy.Load(root)
	if len(q.Decisions) != 1 {
		t.Fatalf("expected exactly 1 deferred decision, got %d", len(q.Decisions))
	}

	if _, err := q.Decide("D-1=approve"); err != nil {
		t.Fatal(err)
	}
	_ = q.Save(root)
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", migrate)); p != "allow" {
		t.Fatalf("approved decision must be allowed, got %q", p)
	}

	secret := claudeShellPayload(root, "gh secret set PROD_TOKEN")
	_ = runHarnessHook(t, root, "PreToolUse", "claude", secret)
	q, _ = autonomy.Load(root)
	_, _ = q.Decide("D-2=reject")
	_ = q.Save(root)
	if resp := runHarnessHook(t, root, "PreToolUse", "claude", secret); permissionOf(resp) != "deny" || !strings.Contains(reasonOf(resp), "REJECTED") {
		t.Fatalf("rejected decision must stay denied, got %+v", resp)
	}
}

// TestAutonomyGovernanceSelfApprovalAndHumanControl kiểm tra AI không thể tự duyệt: lệnh quản trị bị hoãn, lệnh điều khiển dành cho người luôn hỏi trực tiếp.
func TestAutonomyGovernanceSelfApprovalAndHumanControl(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "on")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)

	for _, cmd := range []string{"sen status --approve", `powershell -c "sen done --skip-security"`, "sen status --sync-baseline"} {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))); p != "deny" {
			t.Errorf("governance self-approval %q must be deferred (deny), got %q", cmd, p)
		}
	}
	for _, cmd := range []string{"sen status --decide all=approve", "sen status --autonomy off"} {
		if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "codex", claudeShellPayload(root, cmd))); p != "ask" {
			t.Errorf("human-control command %q must always ask the human, got %q", cmd, p)
		}
	}
}

// TestAutonomyAutoApprovesRoutineRiskWithAuditAndRedactsSecrets kiểm tra force_ask thường được tự cho phép có nhật ký, và giá trị bí mật không bị lưu nguyên văn.
func TestAutonomyAutoApprovesRoutineRiskWithAuditAndRedactsSecrets(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "on")
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)

	resp := runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, "sen status --clean-repo"))
	if permissionOf(resp) != "allow" {
		t.Fatalf("routine force_ask must be auto-approved under autonomy, got %+v", resp)
	}
	q, _ := autonomy.Load(root)
	if len(q.Audit) != 1 || !strings.Contains(q.Audit[0].Target, "--clean-repo") {
		t.Fatalf("auto-approval must be audited, got %+v", q.Audit)
	}
	// AUTO/G11: --allow-edit-tests và --allow-delete phải bị hoãn vào decision queue, tuyệt đối không tự duyệt.
	for _, cmd := range []string{
		"sen begin T9 --reqs R1 --files a_test.go --allow-edit-tests",
		"sen begin T10 --reqs R1 --files a.go --allow-delete",
	} {
		r := runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))
		if permissionOf(r) != "deny" {
			t.Fatalf("AUTO/G11: %q must be deferred (deny) under autonomy, got %+v", cmd, r)
		}
	}

	leak := "echo sk_live_0123456789abcdefABCDEF | npx wrangler secret put STRIPE_KEY"
	_ = runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, leak))
	raw, _ := os.ReadFile(filepath.Join(root, ".sen", "decisions.json"))
	if strings.Contains(string(raw), "sk_live_0123456789abcdefABCDEF") {
		t.Fatalf("secret value leaked into decisions.json: %s", raw)
	}
}

// TestAutonomyOffKeepsAttendedBehavior kiểm tra khi tắt tự hành, force_ask vẫn hỏi người dùng như trước.
func TestAutonomyOffKeepsAttendedBehavior(t *testing.T) {
	t.Setenv("SEN_AUTONOMY", "off")
	root := t.TempDir()
	if p := permissionOf(runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, "sen status --approve"))); p != "ask" {
		t.Fatalf("attended mode must keep asking, got %q", p)
	}
	if _, err := os.Stat(filepath.Join(root, ".sen", "decisions.json")); err == nil {
		t.Fatalf("attended mode must not write a decision queue")
	}
}
