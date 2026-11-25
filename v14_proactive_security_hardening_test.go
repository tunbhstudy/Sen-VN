// Tệp v14_proactive_security_hardening_test.go kiểm thử đầu-cuối 3 cơ chế: thúc đóng pha P5->P6, chặn mã đi tắt và chống ngộ nhận Unit Test.
package senmvp_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// TestV14_ProactiveSDLCClosureStopsStrandedP5 xác minh sau khi verify xong P5, Sen phát chỉ thị đóng pha và Stop hook chặn dừng sớm đúng 1 lần.
func TestV14_ProactiveSDLCClosureStopsStrandedP5(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module p5closure\n\ngo 1.24\n")
	mustSenOK(t, dir, "sdlc", "classify", "--prompt", "Xây dựng phân hệ đối soát doanh thu", "--workflow", "WF_STANDARD")

	st, err := storage.Open(filepath.Join(dir, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pid := range []string{"P0", "P1", "P2", "P3", "P4"} {
		ph, _ := st.GetSSDSPhase(pid)
		ph.GatePassed = true
		ph.Status = "COMPLETED"
		_ = st.UpsertSSDSPhase(*ph)
	}
	_ = st.UpdateCurrentPhase("P5")
	_, _ = st.AddRequirement("REQ-F-001", "Tính doanh thu ròng", "Hàm NetRevenue trừ chi phí chuẩn xác", false)
	_ = st.Close()

	mustSenOK(t, dir, "begin", "TASK-REV-01", "--phase", "P5", "--reqs", "REQ-F-001", "--files", "rev.go,rev_test.go")
	writeRepoFile(t, dir, "rev.go", "// Tệp rev.go cung cấp hàm tính doanh thu ròng.\npackage p5closure\n\n// NetRevenue trả về hiệu giữa tổng thu và chi phí.\nfunc NetRevenue(gross, cost int) int { return gross - cost }\n")
	writeRepoFile(t, dir, "rev_test.go", "// Tệp rev_test.go kiểm thử hàm NetRevenue.\npackage p5closure\n\nimport \"testing\"\n\n// TestNetRevenue xác minh phép trừ doanh thu ròng.\nfunc TestNetRevenue(t *testing.T) {\n\tif NetRevenue(100, 30) != 70 { t.Fatal() }\n}\n")

	verOut := mustSenOK(t, dir, "verify", "TASK-REV-01", "--", "go", "test", "-count=1", "-v", "./...")
	if !strings.Contains(verOut, "[SDLC CLOSURE REQUIRED]") || !strings.Contains(verOut, "sen sdlc gate P5") {
		t.Fatalf("expected sen verify to emit proactive P5->P6 closure directive, got:\n%s", verOut)
	}

	briefOut := mustSenOK(t, dir, "brief")
	if !strings.Contains(briefOut, "CLOSURE REQUIRED: P5 complete") || strings.Contains(briefOut, "ready for `sen done`") {
		t.Fatalf("expected sen brief to guide P5->P6 gate instead of premature sen done, got:\n%s", briefOut)
	}

	// Lần gọi Stop hook đầu tiên phải chặn hành vi dừng sớm tại P5 IN_PROGRESS ("continue").
	rawStop1, stop1 := invokeHookJSON(t, dir, "Stop", map[string]any{
		"hookEventName":     "Stop",
		"cwd":               dir,
		"terminationReason": "NO_TOOL_CALL",
	})
	if stop1["decision"] != "continue" || !strings.Contains(rawStop1, "P5 IN_PROGRESS") {
		t.Fatalf("expected first Stop hook after P5 verification to force continue, got: %s", rawStop1)
	}

	// Lần gọi Stop hook thứ hai cho phép dừng ("allow") để tuyệt đối không tạo vòng lặp vô hạn khi chờ người dùng duyệt.
	_, stop2 := invokeHookJSON(t, dir, "Stop", map[string]any{
		"hookEventName":     "Stop",
		"cwd":               dir,
		"terminationReason": "NO_TOOL_CALL",
	})
	if stop2["decision"] != "allow" {
		t.Fatalf("expected second Stop hook to allow clean stop without infinite loop, got: %+v", stop2)
	}
}

// TestV14_AntiConvenienceShortcutsAndUnitTestIllusionE2E xác minh chặn mật khẩu cứng, auto-seed, ngộ nhận Unit Test và khóa --skip-security.
func TestV14_AntiConvenienceShortcutsAndUnitTestIllusionE2E(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module secguard\n\ngo 1.24\n")
	mustSenOK(t, dir, "init", "--mode", "personal", "--seo", "off")

	// 1. PreToolUse bắt buộc hỏi người dùng (force_ask) cho --skip-security và chặn can thiệp closure_pending qua shell.
	for _, cmdLine := range []string{
		"sen verify T1 --skip-security -- go test ./...",
		"sen done --skip-security",
	} {
		_, resp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
			"hookEventName": "PreToolUse", "cwd": dir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		if resp["decision"] != "force_ask" {
			t.Fatalf("expected %q to trigger force_ask, got: %+v", cmdLine, resp)
		}
	}
	_, denyResp := invokeHookJSON(t, dir, "PreToolUse", map[string]any{
		"hookEventName": "PreToolUse", "cwd": dir,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "rm -f closure_pending"}},
	})
	if denyResp["decision"] != "deny" {
		t.Fatalf("expected shell access to closure_pending denied, got: %+v", denyResp)
	}

	// 2. Mở task chạm bề mặt auth/api -> sen begin phát ngay cảnh báo đối kháng SEN-STD-SEC-001.
	mustSenOK(t, dir, "sdlc", "classify", "--prompt", "Thêm cổng đăng nhập có giới hạn tần suất")
	mustSenOK(t, dir, "intake", "--quote", "Thêm cổng đăng nhập", "--req", "Cổng xác thực chống vét cạn mật khẩu")
	beginOut := mustSenOK(t, dir, "begin", "T-SEC-1", "--reqs", "R1", "--files", "api/auth_handler.go,api/auth_handler_test.go")
	if !strings.Contains(beginOut, "[SEN-STD-SEC-001 ADVERSARIAL MANDATE]") {
		t.Fatalf("expected sen begin to emit SEN-STD-SEC-001 adversarial mandate, got:\n%s", beginOut)
	}

	// 3. Viết mã đi tắt tiện lợi (defaultPassword gắn cứng + X-Forwarded-For[0]) kèm Unit Test kịch bản đẹp (go test vẫn PASS) -> sen verify PHẢI CHẶN!
	writeRepoFile(t, dir, "api/auth_handler.go", `// Tệp auth_handler.go xử lý đăng nhập và giới hạn tần suất theo IP.
package api

import "strings"

// checkRateLimit kiểm tra ngưỡng thử đăng nhập cho một địa chỉ IP.
func checkRateLimit(ip string) bool { return ip != "" }

// HandleLogin trích xuất X-Forwarded-For và kiểm tra tài khoản quản trị.
func HandleLogin(headers map[string]string) bool {
	defaultPassword := "Admin@Shortcut2026!"
	forwardedFor := headers["X-Forwarded-For"]
	ip := strings.Split(forwardedFor, ",")[0]
	return checkRateLimit(ip) && len(defaultPassword) > 0
}
`)
	writeRepoFile(t, dir, "api/auth_handler_test.go", `// Tệp auth_handler_test.go kiểm thử kịch bản đẹp đơn giản.
package api

import "testing"

// TestHandleLoginHappyPath chỉ kiểm tra một IP tĩnh duy nhất.
func TestHandleLoginHappyPath(t *testing.T) {
	if !HandleLogin(map[string]string{"X-Forwarded-For": "192.168.1.10"}) {
		t.Fatal("expected true")
	}
}
`)
	badOut, badCode := runSen(t, dir, "", nil, "verify", "T-SEC-1", "--", "go", "test", "-count=1", "-v", "./...")
	if badCode == 0 || !strings.Contains(badOut, "SEC-SHORTCUT-01") || !strings.Contains(badOut, "SEC-BOUNDARY-01") || !strings.Contains(badOut, "SEC-ADV-01") {
		t.Fatalf("expected sen verify to reject shortcuts & unit-test illusion despite passing go test, got code=%d:\n%s", badCode, badOut)
	}

	// 4. Khắc phục đúng chuẩn: Fail-Fast biến môi trường, lấy IP cuối chuỗi proxy và bổ sung ca kiểm thử đối kháng đa IP giả mạo -> PASS!
	writeRepoFile(t, dir, "api/auth_handler.go", `// Tệp auth_handler.go xử lý đăng nhập an toàn Fail-Fast và chống giả mạo X-Forwarded-For.
package api

import (
	"errors"
	"os"
	"strings"
)

// checkRateLimit kiểm tra ngưỡng thử đăng nhập cho một địa chỉ IP.
func checkRateLimit(ip string) bool { return ip != "" && ip != "1.2.3.4" }

// HandleLogin lấy mật khẩu quản trị từ môi trường và dùng phần tử cuối của X-Forwarded-For.
func HandleLogin(headers map[string]string) (bool, error) {
	adminPw := os.Getenv("INITIAL_SUPERADMIN_PASSWORD")
	if adminPw == "" {
		return false, errors.New("missing INITIAL_SUPERADMIN_PASSWORD")
	}
	forwardedFor := headers["X-Forwarded-For"]
	parts := strings.Split(forwardedFor, ",")
	clientIP := strings.TrimSpace(parts[len(parts)-1])
	return checkRateLimit(clientIP), nil
}
`)
	writeRepoFile(t, dir, "api/auth_handler_test.go", `// Tệp auth_handler_test.go kiểm thử đối kháng chuỗi giả mạo X-Forwarded-For và Fail-Fast.
package api

import "testing"

// TestHandleLoginAdversarialXFFAndFailFast xác minh chặn giả mạo IP đầu chuỗi và báo lỗi khi thiếu biến môi trường.
func TestHandleLoginAdversarialXFFAndFailFast(t *testing.T) {
	hdr := map[string]string{"X-Forwarded-For": "1.2.3.4, 203.0.113.88"}
	if _, err := HandleLogin(hdr); err == nil {
		t.Fatal("expected fail-fast error when INITIAL_SUPERADMIN_PASSWORD is unset")
	}
	t.Setenv("INITIAL_SUPERADMIN_PASSWORD", "StrongEnvPass#2026")
	ok, err := HandleLogin(hdr)
	if err != nil || !ok {
		t.Fatalf("expected rightmost real IP 203.0.113.88 evaluated instead of spoofed 1.2.3.4, got ok=%v err=%v", ok, err)
	}
}
`)
	mustSenOK(t, dir, "verify", "T-SEC-1", "--", "go", "test", "-count=1", "-v", "./...")
	doneOut := mustSenOK(t, dir, "done", "--", "go", "test", "-count=1", "-v", "./...")
	if !strings.Contains(doneOut, "SEN-STD-SEC-001 v1.0.0") || !strings.Contains(doneOut, "PASS") {
		t.Fatalf("expected sen done report to include passing SEN-STD-SEC-001 audit, got:\n%s", doneOut)
	}
}
