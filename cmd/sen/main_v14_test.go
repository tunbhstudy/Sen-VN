// Tệp main_v14_test.go kiểm thử các cờ CLI mới v1.4.0 trên sen init (--mode, --seo, --comments) và sen status (--rekey-hmac).
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestInitV14FlagsAndRekeyHMACCLI xác minh sen init lưu chế độ Dual-Mode/SEO/Comment và sen status --rekey-hmac khôi phục cấu hình v1.2 hợp lệ.
func TestInitV14FlagsAndRekeyHMACCLI(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	code := RunInDir(dir, []string{"init", "--mode", "personal", "--seo", "on", "--comments", "auto"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("sen init failed (code=%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	cfg, exists, err := workspace.VerifySignedConfig(dir)
	if err != nil || !exists || cfg == nil {
		t.Fatalf("VerifySignedConfig failed: exists=%v err=%v", exists, err)
	}
	if cfg.GovernanceMode != "personal" || cfg.SEOStandard != "on" || cfg.CommentStandard != "auto" {
		t.Fatalf("unexpected v1.4 config flags: %+v", *cfg)
	}

	// Xóa .sen/config.hmac để mô phỏng nâng cấp từ v1.2 -> sen status thường bị chặn, nhưng --rekey-hmac phục hồi sạch.
	if err := os.Remove(filepath.Join(dir, ".sen", "config.hmac")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := RunInDir(dir, []string{"status"}, nil, &out, &errBuf); code == 0 {
		t.Fatalf("expected plain status to reject missing config.hmac, got stdout=%s", out.String())
	}
	// --rekey-hmac chỉ chạy từ terminal tương tác của người dùng (agent/script bị từ chối) nên mô phỏng người gõ lệnh.
	prevTerminal := stdinIsTerminal
	stdinIsTerminal = func() bool { return true }
	defer func() { stdinIsTerminal = prevTerminal }()
	out.Reset()
	errBuf.Reset()
	if code := RunInDir(dir, []string{"status", "--rekey-hmac"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected status --rekey-hmac to succeed, got code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Re-signed .sen/config.hmac") {
		t.Fatalf("expected rekey confirmation output, got: %s", out.String())
	}
}
