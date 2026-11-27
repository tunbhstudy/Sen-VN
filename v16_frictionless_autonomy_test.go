// Tệp v16_frictionless_autonomy_test.go kiểm thử cơ chế tự hành mượt giảm popup Accept, chống tự lách sau khi Deny và lọc sản phẩm biên dịch khỏi __BASELINE__ của Sen-VN v1.6.0.
package senmvp_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// TestV160_FrictionlessWFFastAskOnceAndBuildArtifactBaseline xác minh giảm force_ask trên WF_FAST, chỉ miễn hỏi lại sau khi tệp đã thực sự đổi trên đĩa, luôn chặn bí mật/xóa tệp/trailing-dot và bỏ qua *.exe khỏi baseline.
func TestV160_FrictionlessWFFastAskOnceAndBuildArtifactBaseline(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module smoothapp\n\ngo 1.24\n")
	var normalFiles []string
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("m%d.go", i)
		normalFiles = append(normalFiles, name)
		writeRepoFile(t, dir, name, fmt.Sprintf("// Tệp %s cung cấp hằng số kiểm thử.\npackage smoothapp\n\n// V%d trả về giá trị số.\nfunc V%d() int { return %d }\n", name, i, i, i))
	}
	writeRepoFile(t, dir, "auth.go", "// Tệp auth.go kiểm thử tệp trọng yếu.\npackage smoothapp\n\n// AuthOK trả về true.\nfunc AuthOK() bool { return true }\n")
	writeRepoFile(t, dir, ".env", "APP_ENV=dev\n")

	mustSenOK(t, dir, "sdlc", "classify", "--prompt", "Cập nhật ứng dụng cá nhân nhanh")
	mustSenOK(t, dir, "intake", "--quote", "Cap nhat nhieu tep", "--req", "Update 6 normal files, auth.go, and .env")

	// Bước 1 (Ca đối kháng): Khi chưa mở task (openTask == nil), ghi vào .env hoặc server.key phải bị chặn deny (không lọt nhánh fast-allow).
	for _, secretTarget := range []string{".env", "certs/server.key"} {
		_, noTaskResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": dir,
			"toolCall": map[string]any{"name": "write_file", "args": map[string]any{"Path": filepath.Join(dir, secretTarget)}},
		})
		if noTaskResp["decision"] != "deny" {
			t.Fatalf("expected taskless write to %q denied, got: %+v", secretTarget, noTaskResp)
		}
	}

	// Bước 2: Tạo tệp nhị phân app.exe sau khi đã chụp __BASELINE__ -> sen begin KHÔNG bị chặn bởi lỗi out-of-scope file modified.
	writeRepoFile(t, dir, "app.exe", "MZ-binary-artifact")
	scope := strings.Join(append(normalFiles, "auth.go", ".env"), ",")
	mustSenOK(t, dir, "begin", "T-SMOOTH", "--reqs", "R1", "--files", scope)

	// Bước 3: Trên WF_FAST, task LARGE (8 tệp > 5) sửa các tệp thường phải trả về allow ngay (0 popup Accept).
	for _, nf := range normalFiles {
		_, resp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": dir,
			"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, nf)}},
		})
		if resp["decision"] != "allow" {
			t.Fatalf("expected normal file %q allowed on WF_FAST LARGE task, got: %+v", nf, resp)
		}
	}

	// Bước 4: Tệp trọng yếu auth.go -> lần 1 force_ask; nếu người dùng bấm Deny (tệp chưa đổi) -> thử lại VẪN force_ask; sau khi người dùng Accept và tệp đổi trên đĩa -> lần tiếp theo allow.
	_, auth1 := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, "auth.go")}},
	})
	if auth1["decision"] != "force_ask" {
		t.Fatalf("expected first edit of auth.go to trigger force_ask, got: %+v", auth1)
	}
	_, authRetryAfterDeny := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, "auth.go")}},
	})
	if authRetryAfterDeny["decision"] != "force_ask" {
		t.Fatalf("expected retry on unchanged auth.go after user Deny to still trigger force_ask, got: %+v", authRetryAfterDeny)
	}
	writeRepoFile(t, dir, "auth.go", "// Tệp auth.go kiểm thử tệp trọng yếu.\npackage smoothapp\n\n// AuthOK trả về true sau khi người dùng đã duyệt sửa lần 1.\nfunc AuthOK() bool { return true }\n")
	_, authAfterApprove := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, "auth.go")}},
	})
	if authAfterApprove["decision"] != "allow" {
		t.Fatalf("expected subsequent edit of auth.go after approved modification to be allowed, got: %+v", authAfterApprove)
	}

	// Bước 5 (Ca đối kháng): .env, delete_file, --allow-delete, đường dẫn trailing-dot và backtick `.sen` đều bị khóa chặt.
	for attempt := 1; attempt <= 2; attempt++ {
		_, envResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": dir,
			"toolCall": map[string]any{"name": "edit_file", "args": map[string]any{"Path": filepath.Join(dir, ".env")}},
		})
		if envResp["decision"] != "force_ask" {
			t.Fatalf("attempt %d: expected .env edit always gated by force_ask, got: %+v", attempt, envResp)
		}
	}
	_, delResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "delete_file", "args": map[string]any{"Path": filepath.Join(dir, "m1.go")}},
	})
	if delResp["decision"] != "force_ask" {
		t.Fatalf("expected delete_file always gated by force_ask, got: %+v", delResp)
	}
	_, allowDelCmd := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "sen begin T2 --reqs R1 --files m1.go --allow-delete"}},
	})
	if allowDelCmd["decision"] != "force_ask" {
		t.Fatalf("expected --allow-delete gated by force_ask, got: %+v", allowDelCmd)
	}
	_, dotResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "write_file", "args": map[string]any{"Path": filepath.Join(dir, "server.key.")}},
	})
	if dotResp["decision"] != "deny" {
		t.Fatalf("expected Windows trailing-dot path server.key. denied, got: %+v", dotResp)
	}
	_, backtickSen := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "Add-Content .`sen\\snapshots\\T-SMOOTH\\.allow_delete x"}},
	})
	if backtickSen["decision"] != "deny" {
		t.Fatalf("expected backtick-escaped .sen shell command denied, got: %+v", backtickSen)
	}
}
