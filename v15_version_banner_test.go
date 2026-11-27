// Tệp v15_version_banner_test.go kiểm thử hiển thị nhãn phiên bản [Sen-VN v1.5.1] trên mọi lệnh CLI thông thường và hook Antigravity.
package senmvp_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestV151_VersionBannerOnCLIAndHooks xác minh CLI in [Sen-VN v<version>] và hook vẫn giữ JSON thuần kèm chỉ thị phiên bản.
func TestV151_VersionBannerOnCLIAndHooks(t *testing.T) {
	wantTag := "[Sen-VN v" + workspace.CurrentVersion + "]"
	dir := t.TempDir()

	// Bước 1: Mọi lệnh CLI thông thường (init, status, brief) phải in rõ nhãn phiên bản [Sen-VN v<version>] ngay đầu đầu ra.
	initOut := mustSenOK(t, dir, "init", "--mode", "personal")
	if !strings.HasPrefix(strings.TrimSpace(initOut), wantTag) {
		t.Fatalf("expected sen init to start with %q, got:\n%s", wantTag, initOut)
	}
	statusOut := mustSenOK(t, dir, "status")
	if !strings.HasPrefix(strings.TrimSpace(statusOut), wantTag) {
		t.Fatalf("expected sen status to start with %q, got:\n%s", wantTag, statusOut)
	}
	briefOut := mustSenOK(t, dir, "brief")
	if !strings.HasPrefix(strings.TrimSpace(briefOut), wantTag) {
		t.Fatalf("expected sen brief to start with %q, got:\n%s", wantTag, briefOut)
	}

	// Bước 2: Lệnh `sen brief --hook PreInvocation` phải xuất JSON thuần hợp lệ và bơm đúng nhãn phiên bản vào systemMessage.
	rawHook, _ := invokeHookJSON(t, dir, "PreInvocation", map[string]any{
		"hookEventName": "PreInvocation",
		"invocationNum": 1,
		"cwd":           dir,
		"lastUserInput": "Kiểm tra trạng thái dự án",
	})
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawHook)), &parsed); err != nil {
		t.Fatalf("expected valid pure JSON from --hook PreInvocation, got error %v:\n%s", err, rawHook)
	}
	if !strings.Contains(rawHook, wantTag) {
		t.Fatalf("expected hook directive to contain %q, got:\n%s", wantTag, rawHook)
	}
}
