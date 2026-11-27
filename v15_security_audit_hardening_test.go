// Tệp v15_security_audit_hardening_test.go kiểm thử đối kháng 5 kịch bản lách cổng security-audit trước push/deploy của Sen-VN v1.5.0.
package senmvp_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestV15_AdversarialSecurityAuditGateBypasses xác minh chặn mọi kỹ thuật lách --dry-run, cờ toàn cục, $(), OPEN task, sửa đĩa chưa verify, umbrella cd/git -C và AUTOMATED_VALIDATION.
func TestV15_AdversarialSecurityAuditGateBypasses(t *testing.T) {
	// Bước 1: Dựng thư mục mẹ (umbrella) chứa 2 dự án con để kiểm thử cả ngữ cảnh trực tiếp lẫn ngữ cảnh thư mục mẹ.
	umbrella := t.TempDir()
	appDir := filepath.Join(umbrella, "app-a")
	otherDir := filepath.Join(umbrella, "app-b")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeRepoFile(t, otherDir, "go.mod", "module other\n\ngo 1.24\n")
	writeRepoFile(t, appDir, "go.mod", "module hardentest\n\ngo 1.24\n")
	writeRepoFile(t, appDir, "app.go", "// Tệp app.go cung cấp hàm kiểm thử cổng an ninh.\npackage hardentest\n\n// OK trả về true.\nfunc OK() bool { return true }\n")
	writeRepoFile(t, appDir, "app_test.go", "// Tệp app_test.go kiểm thử hàm OK.\npackage hardentest\n\nimport \"testing\"\n\n// TestOK xác minh hàm OK.\nfunc TestOK(t *testing.T) { if !OK() { t.Fatal() } }\n")

	mustSenOK(t, appDir, "init", "--mode", "personal")
	mustSenOK(t, appDir, "intake", "--quote", "Cap nhat app", "--req", "Update app")
	mustSenOK(t, appDir, "begin", "T1", "--reqs", "R1", "--files", "app.go")
	writeRepoFile(t, appDir, "app.go", "// Tệp app.go cung cấp hàm kiểm thử cổng an ninh.\npackage hardentest\n\n// OK trả về trạng thái hợp lệ.\nfunc OK() bool {\n\tval := true\n\treturn val\n}\n")
	mustSenOK(t, appDir, "verify", "T1", "--", "go", "test", "-count=1", "-v", "./...")

	// Bước 2: Chặn các biến thể lách --dry-run, cờ toàn cục, gh release -R, $(...) và g\it trước khi có security-audit.
	bypassCmds := []string{
		"git push --dry-run --no-dry-run origin main",
		"git push -o --dry-run origin main",
		`gh release create v1.0.0 --notes "--dry-run"`,
		"kubectl -n prod apply -f deploy.yaml",
		"helm -n prod upgrade app ./chart",
		"docker --context prod push myorg/app:latest",
		"git --namespace foo push origin main",
		"gh release -R owner/repo create v1.0.0",
		"$(git push origin main)",
		`g\it push origin main`,
	}
	for _, cmd := range bypassCmds {
		_, resp := invokeHookJSON(t, appDir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": appDir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmd}},
		})
		if resp["decision"] != "deny" {
			t.Fatalf("expected adversarial bypass %q denied, got: %+v", cmd, resp)
		}
	}

	// Bước 3: Chặn lách từ thư mục mẹ (umbrella) qua `git -C ./app-a push` và `cd ./app-a && git push`.
	for _, umbCmd := range []string{
		"git -C ./app-a push origin main",
		"cd ./app-a && git push origin main",
	} {
		_, resp := invokeHookJSON(t, umbrella, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": umbrella,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": umbCmd}},
		})
		if resp["decision"] != "deny" {
			t.Fatalf("expected umbrella bypass %q denied, got: %+v", umbCmd, resp)
		}
	}

	// Bước 4: Tự đóng dấu bằng AUTOMATED_VALIDATION KHÔNG được phép mở cổng security-audit.
	mustSenOK(t, appDir, "sdlc", "review", "--phase", "P6",
		"--reviewer", "Security Engineer", "--mode", "AUTOMATED_VALIDATION",
		"--verdict", "PASS", "--notes", "self-minted")
	_, autoResp := invokeHookJSON(t, appDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": appDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if autoResp["decision"] != "deny" {
		t.Fatalf("expected AUTOMATED_VALIDATION rejected by security-audit gate, got: %+v", autoResp)
	}

	// Bước 5: Ghi nhận biên bản độc lập hợp lệ -> mở cổng; sau đó mở task OPEN T2 hoặc sửa trộm tệp trên đĩa -> phải chặn lại ngay.
	mustSenOK(t, appDir, "sdlc", "review", "--phase", "P6",
		"--author", "Software Engineer", "--reviewer", "Security Engineer",
		"--mode", "INDEPENDENT_AI_REVIEW", "--ref", "security-audit",
		"--verdict", "PASS", "--notes", "verified clean")
	_, okResp := invokeHookJSON(t, appDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": appDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if okResp["decision"] != "allow" {
		t.Fatalf("expected git push allowed after valid independent security-audit, got: %+v", okResp)
	}

	// Mở task OPEN T2 nhưng chưa verify -> phải chặn push ngay lập tức.
	mustSenOK(t, appDir, "begin", "T2", "--reqs", "R1", "--files", "app.go")
	_, openResp := invokeHookJSON(t, appDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": appDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if openResp["decision"] != "deny" || !strings.Contains(openResp["reason"].(string), "OPEN") {
		t.Fatalf("expected git push denied while task T2 is OPEN, got: %+v", openResp)
	}
	mustSenOK(t, appDir, "undo", "T2")

	// Sửa trộm app.go trực tiếp trên đĩa ngoài sen begin -> CheckIntegrity phải chặn push.
	writeRepoFile(t, appDir, "app.go", "// Tệp app.go cung cấp hàm kiểm thử cổng an ninh.\npackage hardentest\n\n// OK trả về giá trị bị sửa trộm.\nfunc OK() bool { return false }\n")
	_, dirtyResp := invokeHookJSON(t, appDir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": appDir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin main"}},
	})
	if dirtyResp["decision"] != "deny" {
		t.Fatalf("expected git push denied on unverified disk edit, got: %+v", dirtyResp)
	}
}
