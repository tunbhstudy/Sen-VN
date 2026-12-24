// Tệp repair_config_test.go kiểm thử lối phục hồi `sen status --repair-config` (chỉ người dùng ở terminal, hiện khác biệt,
// khôi phục từ bản sao đã ký, autonomy off, lưu trữ nhật ký tamper) và việc `sen init` không TTY từ chối dự án bị tamper.
package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// stubHuman thay cổng TTY và thử thách mã bằng bản giả cho từng test.
func stubHuman(t *testing.T, tty bool, confirm error) *int {
	t.Helper()
	prevTTY, prevConfirm := stdinIsTerminal, confirmHuman
	calls := 0
	stdinIsTerminal = func() bool { return tty }
	confirmHuman = func(string) error { calls++; return confirm }
	t.Cleanup(func() { stdinIsTerminal, confirmHuman = prevTTY, prevConfirm })
	t.Setenv("SEN_MISSION", "")
	t.Setenv("SEN_AUTONOMY", "")
	return &calls
}

// signedProject tạo dự án đã init và cấu hình chặt (enterprise, autonomy on có bản sao ký) như người dùng thiết lập.
func signedProject(t *testing.T) string {
	t.Helper()
	dir := initFollowupProject(t)
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GovernanceMode = "enterprise"
	cfg.Autonomy = "on"
	cfg.AutonomyNonce = "n0nce1"
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if err := bridge.RecordAutonomyMirror(dir, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bridge.ClearHarnessTamper(dir) })
	return dir
}

// runSenCmd chạy một lệnh sen trong thư mục và trả mã thoát cùng stdout+stderr.
func runSenCmd(dir string, args ...string) (int, string) {
	var out, errBuf bytes.Buffer
	code := RunInDir(dir, args, nil, &out, &errBuf)
	return code, out.String() + errBuf.String()
}

// TestRepairConfigRefusedWithoutTerminal kiểm tra agent/script (stdin không phải console) không chạy được --repair-config.
func TestRepairConfigRefusedWithoutTerminal(t *testing.T) {
	dir := signedProject(t)
	calls := stubHuman(t, false, nil)
	_ = os.WriteFile(filepath.Join(dir, ".sen", "config.json"), []byte(`{"version":"1.4"}`), 0o644)
	code, out := runSenCmd(dir, "status", "--repair-config")
	if code == 0 || !strings.Contains(out, "interactive terminal") {
		t.Fatalf("non-interactive --repair-config must be refused, code=%d out=%s", code, out)
	}
	if *calls != 0 {
		t.Fatal("the challenge must not even be offered without a terminal")
	}
	if _, _, err := workspace.VerifySignedConfig(dir); err == nil {
		t.Fatal("config must stay unverifiable after a refused repair")
	}
}

// TestRepairConfigRestoresSignedBackupAndArchivesTamper kiểm tra người dùng ở terminal khôi phục được config bị sửa trộm.
func TestRepairConfigRestoresSignedBackupAndArchivesTamper(t *testing.T) {
	dir := signedProject(t)
	calls := stubHuman(t, true, nil)
	// Agent sửa trộm: hạ governance về personal; hook ghi tamper.
	_ = os.WriteFile(filepath.Join(dir, ".sen", "config.json"), []byte(`{"version":"1.4","governance_mode":"personal","autonomy":"on"}`), 0o644)
	bridge.RecordHarnessTamper(dir, []string{"config HMAC verification failed"})

	code, out := runSenCmd(dir, "status", "--repair-config")
	if code != 0 {
		t.Fatalf("repair must succeed for the human, code=%d out=%s", code, out)
	}
	if *calls != 1 {
		t.Fatalf("exactly one confirmation challenge expected (after the diff), got %d", *calls)
	}
	if !strings.Contains(out, "last signed config backup") || !strings.Contains(out, "governance_mode") {
		t.Fatalf("output must show the repair base and the diff, got:\n%s", out)
	}
	cfg, exists, err := workspace.VerifySignedConfig(dir)
	if err != nil || !exists {
		t.Fatalf("config must verify after repair: exists=%v err=%v", exists, err)
	}
	if cfg.GovernanceMode != "enterprise" || cfg.Autonomy != "off" {
		t.Fatalf("expected the signed backup values with autonomy off, got governance=%q autonomy=%q", cfg.GovernanceMode, cfg.Autonomy)
	}
	if bridge.AutonomyEnabled(dir) {
		t.Fatal("autonomy must be off after repair")
	}
	if n := bridge.HarnessTamperEvents(dir); n != 0 {
		t.Fatalf("tamper log must be archived, %d event(s) remain", n)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".sen", "harness_tamper.*.archived.log"))
	if len(matches) != 1 {
		t.Fatalf("expected one archived tamper log in .sen, got %v", matches)
	}
}

// TestRepairConfigAbortsWhenChallengeFails kiểm tra gõ sai/hết hạn mã thì không ghi gì.
func TestRepairConfigAbortsWhenChallengeFails(t *testing.T) {
	dir := signedProject(t)
	stubHuman(t, true, errors.New("refused: the confirmation code did not match"))
	_ = os.WriteFile(filepath.Join(dir, ".sen", "config.json"), []byte(`{"version":"1.4"}`), 0o644)
	if code, out := runSenCmd(dir, "status", "--repair-config"); code == 0 {
		t.Fatalf("failed challenge must abort, out=%s", out)
	}
	if _, _, err := workspace.VerifySignedConfig(dir); err == nil {
		t.Fatal("config must not be re-signed when the challenge fails")
	}
}

// TestInitRefusesDeletedConfigWithoutTerminal kiểm tra xóa cả 3 tệp cấu hình rồi chạy `sen init` không TTY: từ chối, ghi
// tamper, không tạo config mặc định; sau đó người dùng phục hồi bằng --repair-config.
func TestInitRefusesDeletedConfigWithoutTerminal(t *testing.T) {
	dir := signedProject(t)
	stubHuman(t, false, nil)
	for _, n := range []string{"config.json", "config.sha256", "config.hmac"} {
		_ = os.Remove(filepath.Join(dir, ".sen", n))
	}
	code, out := runSenCmd(dir, "init")
	if code == 0 || !strings.Contains(out, "sen status --repair-config") {
		t.Fatalf("non-interactive init must refuse and point to --repair-config, code=%d out=%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, ".sen", "config.json")); err == nil {
		t.Fatal("init must not recreate a deleted config from a non-interactive session")
	}
	if bridge.HarnessTamperEvents(dir) == 0 {
		t.Fatal("the deletion must be recorded")
	}

	stubHuman(t, true, nil)
	if code, out := runSenCmd(dir, "status", "--repair-config"); code != 0 {
		t.Fatalf("human repair must succeed, code=%d out=%s", code, out)
	}
	cfg, _, err := workspace.VerifySignedConfig(dir)
	if err != nil || cfg.GovernanceMode != "enterprise" {
		t.Fatalf("repair must restore the last signed backup, cfg=%+v err=%v", cfg, err)
	}
}

// TestInitOnTamperedConfigPointsToRepair kiểm tra `sen init` gặp config hỏng chữ ký thì báo đúng lệnh phục hồi.
func TestInitOnTamperedConfigPointsToRepair(t *testing.T) {
	dir := signedProject(t)
	stubHuman(t, false, nil)
	_ = os.WriteFile(filepath.Join(dir, ".sen", "config.json"), []byte(`{"version":"1.4"}`), 0o644)
	code, out := runSenCmd(dir, "init")
	if code == 0 || !strings.Contains(out, "sen status --repair-config") {
		t.Fatalf("init on a tampered config must fail with the repair hint, code=%d out=%s", code, out)
	}
}

// TestRepairConfigWithOtherHumanFlagStillUsesGate kiểm tra ghép --repair-config với cờ chỉ-dành-cho-người khác không né cổng thường.
func TestRepairConfigWithOtherHumanFlagStillUsesGate(t *testing.T) {
	if onlyRepairConfigGate("status", []string{"--repair-config", "--decide", "all=approve"}) {
		t.Fatal("--repair-config combined with --decide must go through the normal human gate")
	}
	if !onlyRepairConfigGate("status", []string{"--repair-config"}) {
		t.Fatal("--repair-config alone must use the in-command challenge")
	}
}

// TestRepairConfigWithoutTrustedBaseShowsAgentChanges (review lần 2, L4): mất khóa OS (bản sao không xác minh được) + agent hạ
// governance -> repair không được so tệp với chính nó; phải cảnh báo, hiện governance_mode và ghi giá trị mặc định an toàn.
func TestRepairConfigWithoutTrustedBaseShowsAgentChanges(t *testing.T) {
	dir := signedProject(t)
	stubHuman(t, true, nil)
	key, err := workspace.ProjectHMACKeyPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(key)
	_ = os.WriteFile(filepath.Join(dir, ".sen", "config.json"), []byte(`{"version":"1.4","governance_mode":"personal","project_verify_cmd":["go","version"]}`), 0o644)
	code, out := runSenCmd(dir, "status", "--repair-config")
	if code != 0 {
		t.Fatalf("repair failed: %s", out)
	}
	if !strings.Contains(out, "SAFE DEFAULTS") || !strings.Contains(out, "NOT trusted") {
		t.Fatalf("repair must warn that no trusted base exists, got:\n%s", out)
	}
	if !strings.Contains(out, `governance_mode: "personal" -> "auto"`) {
		t.Fatalf("diff must show the agent-written governance_mode being replaced, got:\n%s", out)
	}
	cfg, _, err := workspace.VerifySignedConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GovernanceMode == "personal" || strings.Join(cfg.ProjectVerifyCmd, " ") == "go version" {
		t.Fatalf("unverified on-disk values must not be re-signed, got governance=%q verify=%v", cfg.GovernanceMode, cfg.ProjectVerifyCmd)
	}
}

// TestRepairConfigAfterReplayUsesSignedBackup (review lần 2, L3): bộ config cũ hợp lệ bị phát lại -> repair báo không xác minh
// được, lấy bản sao đã ký mới nhất làm nền và diff hiện đúng trường bị hạ.
func TestRepairConfigAfterReplayUsesSignedBackup(t *testing.T) {
	dir := signedProject(t)
	stubHuman(t, true, nil)
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GovernanceMode = "personal"
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	names := []string{"config.json", "config.sha256", "config.hmac"}
	weak := map[string][]byte{}
	for _, n := range names {
		weak[n], _ = os.ReadFile(filepath.Join(dir, ".sen", n))
	}
	cfg.GovernanceMode = "enterprise"
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		_ = os.WriteFile(filepath.Join(dir, ".sen", n), weak[n], 0o644)
	}
	code, out := runSenCmd(dir, "status", "--repair-config")
	if code != 0 {
		t.Fatalf("repair failed: %s", out)
	}
	if !strings.Contains(out, "replayed") || !strings.Contains(out, "last signed config backup") || !strings.Contains(out, `governance_mode: "personal" -> "enterprise"`) {
		t.Fatalf("repair must flag the replay, use the signed backup and show the downgrade, got:\n%s", out)
	}
	got, _, err := workspace.VerifySignedConfig(dir)
	if err != nil || got.GovernanceMode != "enterprise" {
		t.Fatalf("expected the strict backup values after repair, got %+v err=%v", got, err)
	}
}
