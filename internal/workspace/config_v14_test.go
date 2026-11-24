// Tệp config_v14_test.go kiểm thử các trường cấu hình v1.4.0 và cơ chế phục hồi chữ ký HMAC an toàn (RekeyLegacyHMAC).
package workspace_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestRuntimeConfig_V14FieldsRoundTrip xác minh toàn bộ trường cấu hình Dual-Mode, SEO, Comment và Git/CI được lưu và ký HMAC nguyên vẹn.
func TestRuntimeConfig_V14FieldsRoundTrip(t *testing.T) {
	root := t.TempDir()
	want := workspace.RuntimeConfig{
		Version:                  "1.4",
		SSDSVersion:              "1.1.0",
		DomainProfile:            "web",
		GovernanceMode:           "personal",
		SEOStandard:              "on",
		CommentStandard:          "auto",
		GitAutoPush:              true,
		GitAutoPushMain:          true,
		GitMainApprovedRemoteURL: "https://github.com/developerfs0110/Sen-VN.git",
		GitMainApprovedBranch:    "main",
		GitWatchCI:               true,
		MaxCIRepairRounds:        3,
	}
	if err := workspace.SaveSignedConfig(root, want); err != nil {
		t.Fatalf("SaveSignedConfig failed: %v", err)
	}
	got, exists, err := workspace.VerifySignedConfig(root)
	if err != nil || !exists || got == nil {
		t.Fatalf("VerifySignedConfig failed: exists=%v err=%v", exists, err)
	}
	if got.GovernanceMode != want.GovernanceMode || got.SEOStandard != want.SEOStandard ||
		got.CommentStandard != want.CommentStandard || !got.GitAutoPushMain ||
		got.GitMainApprovedRemoteURL != want.GitMainApprovedRemoteURL ||
		got.GitMainApprovedBranch != want.GitMainApprovedBranch || got.MaxCIRepairRounds != 3 {
		t.Fatalf("round-trip mismatch:\n got=%+v\nwant=%+v", *got, want)
	}
}

// TestRekeyLegacyHMAC_MigratesValidSHA256AndRejectsTampered xác minh --rekey-hmac chỉ phục hồi khi SHA-256 và chuỗi SQLite còn nguyên vẹn.
func TestRekeyLegacyHMAC_MigratesValidSHA256AndRejectsTampered(t *testing.T) {
	// Trường hợp 1: Dự án legacy v1.2 thiếu .sen/config.hmac nhưng SHA-256 và SQLite hoàn toàn nguyên vẹn -> RekeyLegacyHMAC thành công.
	root := t.TempDir()
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{
		Version: "1.2", SSDSVersion: "1.0.0", DomainProfile: "code",
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, ".sen", "config.hmac")); err != nil {
		t.Fatal(err)
	}
	if _, _, vErr := workspace.VerifySignedConfig(root); vErr == nil {
		t.Fatalf("expected missing config.hmac to fail normal VerifySignedConfig")
	}
	if err := workspace.RekeyLegacyHMAC(root, st); err != nil {
		t.Fatalf("expected RekeyLegacyHMAC to recover valid legacy config: %v", err)
	}
	recovered, exists, vErr := workspace.VerifySignedConfig(root)
	if vErr != nil || !exists || recovered == nil {
		t.Fatalf("expected VerifySignedConfig to pass after RekeyLegacyHMAC, got exists=%v err=%v", exists, vErr)
	}
	if recovered.SSDSVersion != "1.0.0" {
		t.Fatalf("expected pinned SSDSVersion 1.0.0 preserved, got %q", recovered.SSDSVersion)
	}

	// Trường hợp 2: Tệp .sen/config.json bị sửa lén (sai SHA-256) -> RekeyLegacyHMAC bắt buộc từ chối.
	rootBad := t.TempDir()
	stBad, err := storage.Open(filepath.Join(rootBad, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stBad.Close()
	if err := workspace.SaveSignedConfig(rootBad, workspace.RuntimeConfig{Version: "1.2", DomainProfile: "code"}); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(rootBad, ".sen", "config.hmac"))
	if err := os.WriteFile(filepath.Join(rootBad, ".sen", "config.json"), []byte(`{"version":"1.2","express_mode":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := workspace.RekeyLegacyHMAC(rootBad, stBad); err == nil || !strings.Contains(err.Error(), "integrity hash mismatch") {
		t.Fatalf("expected RekeyLegacyHMAC to reject tampered config.json, got: %v", err)
	}
}
