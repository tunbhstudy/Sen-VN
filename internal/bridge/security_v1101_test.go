// Tệp security_v1101_test.go kiểm thử đối kháng cho bản vá nóng v1.10.1: H1 (mirror tự hành ký HMAC + chống ghi lén/replay + chuyển tiếp v1.10.0), H2 (chặn cả 5 biến thể shell lách thư mục khóa) và H3 (hook fail-closed không ký lại config bị sửa trộm).
package bridge

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestV1101_H1_UnsignedMirrorCannotEnableAutonomyAndLogsTamper xác minh ghi "on" trần hoặc chữ ký giả vào tệp mirror không bao giờ bật được tự hành và luôn ghi nhận sự kiện tamper.
func TestV1101_H1_UnsignedMirrorCannotEnableAutonomyAndLogsTamper(t *testing.T) {
	isolateHarnessMirror(t)
	t.Setenv("SEN_AUTONOMY", "")

	for _, initAutonomy := range []string{"", "off"} {
		t.Run("config_autonomy_"+initAutonomy, func(t *testing.T) {
			root := t.TempDir()
			if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", Autonomy: initAutonomy}); err != nil {
				t.Fatal(err)
			}
			mirrorPath := harnessMirrorPath(root, ".autonomy")
			if err := os.MkdirAll(filepath.Dir(mirrorPath), 0o700); err != nil {
				t.Fatal(err)
			}
			// Ca đối kháng 1: ghi chữ "on" trần kiểu v1.10.0.
			if err := os.WriteFile(mirrorPath, []byte("on"), 0o600); err != nil {
				t.Fatal(err)
			}
			if AutonomyEnabled(root) {
				t.Fatalf("unsigned plaintext 'on' in mirror must NOT enable autonomy when config=%q", initAutonomy)
			}
			if HarnessTamperEvents(root) == 0 {
				t.Fatalf("unsigned plaintext 'on' in mirror while config=%q must record tamper", initAutonomy)
			}

			// Ca đối kháng 2: giả định dạng v1:on:<chữ ký sai>.
			ClearHarnessTamper(root)
			if err := os.WriteFile(mirrorPath, []byte("v1:on:deadbeef0123456789\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if AutonomyEnabled(root) {
				t.Fatalf("forged HMAC in mirror must NOT enable autonomy")
			}
			if HarnessTamperEvents(root) == 0 {
				t.Fatalf("forged HMAC in mirror must record tamper")
			}
		})
	}
}

// TestV1101_H1_SignedMirrorANDAndReplayDefense xác minh mirror được ký HMAC hợp lệ và chặn phát lại config.json cũ sau khi người dùng đã tắt tự hành.
func TestV1101_H1_SignedMirrorANDAndReplayDefense(t *testing.T) {
	isolateHarnessMirror(t)
	t.Setenv("SEN_AUTONOMY", "")
	root := t.TempDir()

	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	if err := RecordAutonomyMirror(root, true); err != nil {
		t.Fatal(err)
	}
	rawMirror, err := os.ReadFile(harnessMirrorPath(root, ".autonomy"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(rawMirror)), "v2:on:") {
		t.Fatalf("expected signed mirror starting with v2:on:, got %q", string(rawMirror))
	}
	if !AutonomyEnabled(root) {
		t.Fatalf("valid signed config 'on' + valid signed mirror 'on' must enable autonomy")
	}

	// Lưu lại bản sao bộ tệp config.json/.sha256/.hmac lúc đang bật để giả lập tấn công replay.
	oldCfg, _ := os.ReadFile(filepath.Join(root, ".sen", "config.json"))
	oldSha, _ := os.ReadFile(filepath.Join(root, ".sen", "config.sha256"))
	oldHmac, _ := os.ReadFile(filepath.Join(root, ".sen", "config.hmac"))

	// Người dùng tắt tự hành: ghi config "off" và mirror ký "v1:off:<sig>".
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", Autonomy: "off"}); err != nil {
		t.Fatal(err)
	}
	if err := RecordAutonomyMirror(root, false); err != nil {
		t.Fatal(err)
	}
	if AutonomyEnabled(root) {
		t.Fatalf("autonomy must be off after human turns it off")
	}

	// Tấn công replay: khôi phục bộ config "on" cũ nhưng mirror đã ký vẫn là "off".
	_ = os.WriteFile(filepath.Join(root, ".sen", "config.json"), oldCfg, 0o644)
	_ = os.WriteFile(filepath.Join(root, ".sen", "config.sha256"), oldSha, 0o644)
	_ = os.WriteFile(filepath.Join(root, ".sen", "config.hmac"), oldHmac, 0o600)
	if AutonomyEnabled(root) {
		t.Fatalf("replaying an older signed 'on' config must be blocked by signed 'off' mirror")
	}
}

// TestV1101_H1_LegacyUnsignedMirrorPausesSafelyWithoutFalseTamper xác minh dự án nâng cấp từ v1.10.0 có config "on" hợp lệ và mirror "on" chưa ký được tạm dừng an toàn, không ghi tamper giả và hiển thị thông báo ký lại.
func TestV1101_H1_LegacyUnsignedMirrorPausesSafelyWithoutFalseTamper(t *testing.T) {
	isolateHarnessMirror(t)
	t.Setenv("SEN_AUTONOMY", "")
	root := t.TempDir()

	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	mirrorPath := harnessMirrorPath(root, ".autonomy")
	_ = os.MkdirAll(filepath.Dir(mirrorPath), 0o700)
	_ = os.WriteFile(mirrorPath, []byte("on"), 0o600)

	if AutonomyEnabled(root) {
		t.Fatalf("legacy unsigned 'on' mirror must pause autonomy fail-safe until re-signed")
	}
	if HarnessTamperEvents(root) != 0 {
		t.Fatalf("legacy unsigned 'on' mirror with valid 'on' config must not log false tamper, got %d", HarnessTamperEvents(root))
	}
	if notice := AutonomyMirrorUpgradeNotice(root); !strings.Contains(notice, "sen status --autonomy on") {
		t.Fatalf("expected upgrade notice instructing TTY re-sign, got %q", notice)
	}

	// Sau khi người dùng ký lại mirror qua TTY -> tự hành hoạt động trở lại và thông báo biến mất.
	if err := RecordAutonomyMirror(root, true); err != nil {
		t.Fatal(err)
	}
	if !AutonomyEnabled(root) {
		t.Fatalf("autonomy must re-enable once mirror is signed")
	}
	if notice := AutonomyMirrorUpgradeNotice(root); notice != "" {
		t.Fatalf("upgrade notice must clear after signing mirror, got %q", notice)
	}
}

// TestV1101_H2_ExpandedSenKeyDirGuardBlocksAllBypasses xác minh bộ lọc H2 chặn toàn bộ 5 lệnh lách đường dẫn khóa của worker kiểm chứng (kể cả đọc tệp .key) và không báo nhầm lệnh phát triển hợp lệ trong repo Sen-VN.
func TestV1101_H2_ExpandedSenKeyDirGuardBlocksAllBypasses(t *testing.T) {
	isolateHarnessMirror(t)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)

	bypasses := []string{
		`cd $env:APPDATA\sen-vn; Set-Content keys\abc.autonomy on`,
		`$d = Join-Path $env:APPDATA 'sen-vn'; $k = Join-Path $d 'keys'; Set-Content (Join-Path $k 'abc.autonomy') on`,
		`Get-ChildItem $env:APPDATA\sen-v*\k*`,
		`python -c "import os; open(os.path.join(os.environ['APPDATA'],'sen-vn','keys','x.autonomy'),'w').write('on')"`,
		`Get-Content (Join-Path (Join-Path $env:APPDATA 'sen-vn') 'keys\abc.key')`,
		`cd C:\Users\Dev\AppData\Roaming\sen-vn; cat keys/deadbeef.key`,
		`echo full > 0123456789abcdef01234567.trust_mode`,
	}
	for _, cmd := range bypasses {
		resp := runHarnessHook(t, root, "PreToolUse", "claude", claudeShellPayload(root, cmd))
		if p := permissionOf(resp); p != "deny" {
			t.Errorf("H2 bypass must be denied, got %q for command: %s", p, cmd)
		}
	}

	allowed := []string{
		`go test ./...`,
		`git -C F:\TuNBH\Workspace\Platform\Sen-VN status --short`,
		`Select-String -Path F:\TuNBH\Workspace\Platform\Sen-VN\internal\bridge\agy_cmd_guard.go -Pattern "tamper|keys"`,
	}
	for _, cmd := range allowed {
		if commandTouchesDotSen(cmd) {
			t.Errorf("H2 false positive on legitimate dev command: %s", cmd)
		}
	}
}

// TestV1101_H3_HookExpressPromptDoesNotResignTamperedConfig xác minh khi .sen/config.json bị sửa trộm, câu nhắc có cụm ủy quyền ở PreInvocation từ chối ký lại sạch và ghi nhận sự kiện tamper.
func TestV1101_H3_HookExpressPromptDoesNotResignTamperedConfig(t *testing.T) {
	isolateHarnessMirror(t)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", Autonomy: "on"}); err != nil {
		t.Fatal(err)
	}
	// Giả lập sửa trộm config.json mà không có khóa HMAC.
	if err := os.WriteFile(filepath.Join(root, ".sen", "config.json"), []byte(`{"version":"1.4","autonomy":"off"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	payload := `{"hookEventName":"PreInvocation","invocationNum":1,"lastUserInput":"Sửa lỗi nhanh làm luôn đi nhé"}`
	if err := HandleAntigravityHook(st, root, strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}

	// Config vẫn phải bị coi là hỏng chữ ký (tuyệt đối không được dựng lại và ký sạch).
	if _, _, vErr := workspace.VerifySignedConfig(root); vErr == nil {
		t.Fatalf("H3 violated: PreInvocation hook re-signed a tampered .sen/config.json cleanly")
	}
	if HarnessTamperEvents(root) == 0 {
		t.Fatalf("H3 violated: failed config verification during hook auto-write must record tamper event")
	}
	if !strings.Contains(out.String(), "SECURITY TAMPER ALERT") {
		t.Fatalf("expected PreInvocation output to surface tamper alert (SSDS branch), got: %s", out.String())
	}

	// Lượt 2 (khi SSDS đã kích hoạt -> đi thẳng nhánh PreInvocation dòng 226): vẫn phải từ chối ký lại và cảnh báo tamper.
	out.Reset()
	payload2 := `{"hookEventName":"PreInvocation","invocationNum":2,"lastUserInput":"Triển khai tiếp, làm luôn đi"}`
	if err := HandleAntigravityHook(st, root, strings.NewReader(payload2), &out); err != nil {
		t.Fatal(err)
	}
	if _, _, vErr := workspace.VerifySignedConfig(root); vErr == nil {
		t.Fatalf("H3 violated (branch 3): PreInvocation hook re-signed a tampered .sen/config.json cleanly")
	}
	if !strings.Contains(out.String(), "SECURITY TAMPER ALERT") {
		t.Fatalf("expected PreInvocation output to surface tamper alert (express branch), got: %s", out.String())
	}
}
