// Tệp v15_panoramic_security_audit_test.go kiểm thử e2e cơ chế phản hồi toàn cảnh đa mục (Kiểu A) và cổng bắt buộc security-audit trước push/deploy của Sen-VN v1.5.0.
package senmvp_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// TestV15_PanoramicMultiPartPromptNarrationModeA xác minh nhận diện tin nhắn đa mục/câu hỏi và bơm chỉ thị toàn cảnh Kiểu A trong PreInvocation.
func TestV15_PanoramicMultiPartPromptNarrationModeA(t *testing.T) {
	// Bước 1: Kiểm tra bộ phân loại DetectMultiPartOrQuestionPrompt với tin nhắn đa mục, có câu hỏi và câu lệnh đơn.
	multiPrompt := "1. Sen có cơ chế giải thích chưa?\n2. hãy làm theo đề xuất\n3. bổ sung bot telegram cấp mã"
	if !bridge.DetectMultiPartOrQuestionPrompt(multiPrompt) {
		t.Fatalf("expected multi-part numbered prompt to trigger panoramic Mode A")
	}
	if !bridge.DetectMultiPartOrQuestionPrompt("Sen hiện tại không có cơ chế tự động check security audit?") {
		t.Fatalf("expected question prompt to trigger panoramic Mode A")
	}
	if bridge.DetectMultiPartOrQuestionPrompt("Sửa màu nút bấm sang xanh dương") {
		t.Fatalf("expected simple single-item prompt not to trigger extra multi-part banner")
	}

	// Bước 2: Kiểm tra hook PreInvocation bơm đúng chỉ thị Kiểu A cho prompt đa mục và giữ gọn cho prompt đơn.
	dir := t.TempDir()
	mustSenOK(t, dir, "init", "--mode", "personal")

	rawMulti, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 1,
		"cwd":           dir,
		"lastUserInput": multiPrompt,
	})
	if !strings.Contains(rawMulti, "[SEN ĐA MỤC / CÂU HỎI — TOÀN CẢNH KIỂU A]") {
		t.Fatalf("expected panoramic Mode A directive for multi-part Vietnamese prompt, got:\n%s", rawMulti)
	}

	rawSingle, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 1,
		"cwd":           dir,
		"lastUserInput": "Sửa màu nút bấm sang xanh dương",
	})
	if strings.Contains(rawSingle, "[SEN ĐA MỤC / CÂU HỎI — TOÀN CẢNH KIỂU A]") {
		t.Fatalf("expected single-item prompt not to emit multi-part banner, got:\n%s", rawSingle)
	}
	if !strings.Contains(rawSingle, "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT]") {
		t.Fatalf("expected base Vietnamese narration directive, got:\n%s", rawSingle)
	}
}

// TestV15_MandatorySecurityAuditBeforePushAndDeploy xác minh chặn push/deploy khi thiếu hoặc lỗi thời biên bản security-audit trên dự án có code.
func TestV15_MandatorySecurityAuditBeforePushAndDeploy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit(bareDir, "init", "--bare")

	// Bước 1: Dựng kho mã nguồn cá nhân (WF_FAST), thực hiện intake -> begin -> verify tác vụ T1.
	repoDir := t.TempDir()
	runGit(repoDir, "init", "-b", "main")
	runGit(repoDir, "config", "user.name", "Sen V15")
	runGit(repoDir, "config", "user.email", "sen-v15@example.local")
	writeRepoFile(t, repoDir, "go.mod", "module secgate\n\ngo 1.24\n")
	writeRepoFile(t, repoDir, "svc.go", "// Tệp svc.go cung cấp hàm kiểm tra sức khỏe dịch vụ.\npackage secgate\n\n// Healthy trả về true khi dịch vụ hoạt động ổn định.\nfunc Healthy() bool { return true }\n")
	writeRepoFile(t, repoDir, "svc_test.go", "// Tệp svc_test.go kiểm thử hàm Healthy.\npackage secgate\n\nimport \"testing\"\n\n// TestHealthy xác minh trạng thái hoạt động.\nfunc TestHealthy(t *testing.T) { if !Healthy() { t.Fatal() } }\n")
	runGit(repoDir, "add", "go.mod", "svc.go", "svc_test.go")
	runGit(repoDir, "commit", "-m", "init")
	runGit(repoDir, "remote", "add", "origin", bareDir)
	runGit(repoDir, "push", "-u", "origin", "main")

	mustSenOK(t, repoDir, "init", "--mode", "personal")
	mustSenOK(t, repoDir, "intake", "--quote", "Cập nhật hàm Healthy", "--req", "Update Healthy function")
	mustSenOK(t, repoDir, "begin", "T1", "--reqs", "R1", "--files", "svc.go")
	writeRepoFile(t, repoDir, "svc.go", "// Tệp svc.go cung cấp hàm kiểm tra sức khỏe dịch vụ.\npackage secgate\n\n// Healthy trả về trạng thái sẵn sàng của dịch vụ.\nfunc Healthy() bool {\n\tok := true\n\treturn ok\n}\n")
	verOut := mustSenOK(t, repoDir, "verify", "T1", "--", "go", "test", "-count=1", "-v", "./...")
	if !strings.Contains(verOut, "security-audit") {
		t.Fatalf("expected post-verify closure hint to mandate security-audit, got:\n%s", verOut)
	}

	// Bước 2: Chưa có biên bản security-audit -> PreToolUse chặn mọi lệnh push/deploy (kể cả bọc qua powershell -c), cho phép --dry-run, và sen done --push thất bại.
	for _, blockedCmd := range []string{
		"git push origin main",
		`powershell -c "git push origin main"`,
		"docker push myorg/secgate:latest",
		"vercel --prod",
		"fly deploy",
	} {
		_, resp := invokeHookJSON(t, repoDir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": repoDir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": blockedCmd}},
		})
		if resp["decision"] != "deny" {
			t.Fatalf("expected %q denied before security-audit, got: %+v", blockedCmd, resp)
		}
	}
	_, dryResp := invokeHookJSON(t, repoDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": repoDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --dry-run origin main"}},
	})
	if dryResp["decision"] != "allow" {
		t.Fatalf("expected git push --dry-run allowed, got: %+v", dryResp)
	}
	if out, code := runSen(t, repoDir, "", nil, "done", "--push", "--allow-main", "--commit-msg", "feat: un-audited push"); code == 0 || !strings.Contains(out, "pre-push security-audit gate failed") {
		t.Fatalf("expected sen done --push blocked before security-audit, got code=%d:\n%s", code, out)
	}

	// Bước 3: Ghi nhận biên bản security-audit PASS cho mốc hiện tại -> PreToolUse cho phép push và sen done --push thành công.
	mustSenOK(t, repoDir, "sdlc", "review", "--phase", "P6",
		"--author", "Software Engineer", "--reviewer", "Security Engineer",
		"--mode", "INDEPENDENT_AI_REVIEW", "--ref", "security-audit",
		"--verdict", "PASS", "--notes", "Đã rà soát an ninh toàn bộ diff, không còn lỗ hổng")
	_, allowResp := invokeHookJSON(t, repoDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": repoDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if allowResp["decision"] != "allow" {
		t.Fatalf("expected git push allowed after fresh security-audit, got: %+v", allowResp)
	}
	pushOut := mustSenOK(t, repoDir, "done", "--push", "--allow-main", "--commit-msg", "feat: audited push")
	if !strings.Contains(pushOut, "[GIT PUSH] origin/main") {
		t.Fatalf("expected sen done --push success after security-audit, got:\n%s", pushOut)
	}

	// Bước 4 (Ca đối kháng): Sửa mã tiếp ở T2 và verify -> biên bản security-audit cũ phải hết hiệu lực và bị chặn push lại.
	mustSenOK(t, repoDir, "begin", "T2", "--reqs", "R1", "--files", "svc.go")
	writeRepoFile(t, repoDir, "svc.go", "// Tệp svc.go cung cấp hàm kiểm tra sức khỏe dịch vụ.\npackage secgate\n\n// Healthy trả về trạng thái sẵn sàng sau đợt cập nhật 2.\nfunc Healthy() bool {\n\tready := true\n\treturn ready\n}\n")
	mustSenOK(t, repoDir, "verify", "T2", "--", "go", "test", "-count=1", "-v", "./...")
	_, staleResp := invokeHookJSON(t, repoDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": repoDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if staleResp["decision"] != "deny" {
		t.Fatalf("expected stale security-audit rejected after new verified code edit T2, got: %+v", staleResp)
	}

	// Bước 5: Dự án phi mã nguồn (--profile docs) không bị chặn bởi cổng security-audit mã nguồn.
	docsDir := t.TempDir()
	writeRepoFile(t, docsDir, "README.md", "# Notes\n")
	mustSenOK(t, docsDir, "init", "--profile", "docs")
	_, docsResp := invokeHookJSON(t, docsDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": docsDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if docsResp["decision"] != "allow" {
		t.Fatalf("expected docs-only project exempt from code security-audit push gate, got: %+v", docsResp)
	}
}

