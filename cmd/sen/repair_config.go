// Tệp repair_config.go cài đặt `sen status --repair-config`: lối phục hồi duy nhất khi .sen/config.json hỏng chữ ký HMAC hoặc
// bị xóa. Chỉ người dùng ở terminal tương tác (ngoài mission) chạy được: lệnh in khác biệt, buộc gõ lại mã xác nhận 6 ký tự
// trên console, ký lại cấu hình với giá trị an toàn (autonomy off) rồi lưu trữ nhật ký tamper (không xóa bằng chứng).
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// repairConfigReason là lý do hiển thị trong thử thách xác nhận của `--repair-config`.
const repairConfigReason = "Sen Autonomy Gate: re-sign .sen/config.json with safe values (autonomy off) and archive the tamper log via `sen status --repair-config`."

// newAutonomyNonce sinh mã ngẫu nhiên gắn cấu hình tự hành với bản sao ngoài workspace.
func newAutonomyNonce() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// runRepairConfig chọn bản cấu hình gốc tốt nhất, ép giá trị an toàn, in khác biệt, xác nhận người dùng rồi ký lại.
func runRepairConfig(root string, st *storage.Store, stdout io.Writer) error {
	// Bước 1: Phòng thủ chiều sâu ngoài cổng enforceHumanGate: không TTY hoặc trong mission thì từ chối.
	if !stdinIsTerminal() || insideMission() {
		return fmt.Errorf("refused: `sen status --repair-config` must be typed by the human in an interactive terminal (not by an AI agent, script, or mission)")
	}
	cfgPath := filepath.Join(root, ".sen", "config.json")
	onDiskRaw, _ := os.ReadFile(cfgPath)
	verified, exists, verifyErr := workspace.VerifySignedConfig(root)

	// Bước 2: Chọn nền theo thứ tự tin cậy: config đang hợp lệ > bản sao đã ký ngoài workspace > giá trị mặc định an toàn.
	// Không bao giờ lấy nội dung trên đĩa chưa kiểm làm nền (review lần 2, L4): khi mất/thay khóa, mọi giá trị agent đã ghi
	// vào tệp đó sẽ bị thay bằng mặc định và hiện ra trong diff để người dùng thấy rõ.
	var base Config
	source := ""
	untrusted := false
	switch {
	case verifyErr == nil && exists && verified != nil:
		base, source = *verified, "current .sen/config.json (signature valid)"
	default:
		if bak, _, bErr := workspace.ReadSignedConfigBackup(root); bErr == nil {
			base, source = *bak, "last signed config backup in the Sen key directory"
		} else {
			base, source, untrusted = Config{}, "built-in SAFE DEFAULTS (no signed config or signed backup could be verified)", true
		}
	}
	repaired, err := safeRepairedConfig(root, st, base)
	if err != nil {
		return err
	}

	// Bước 3: In tình trạng và khác biệt giữa tệp trên đĩa và cấu hình sẽ ký.
	status := "valid"
	switch {
	case verifyErr != nil:
		status = "FAILED: " + verifyErr.Error()
	case !exists:
		status = "MISSING"
		if reason := bridge.ConfigAbsenceTamperReason(root); reason != "" {
			status += " (deleted while " + reason + ")"
		}
	}
	fmt.Fprintf(stdout, "Config verification: %s\nRepair base: %s\nTamper events recorded: %d\n", status, source, bridge.HarnessTamperEvents(root))
	if untrusted {
		fmt.Fprintln(stdout, "WARNING: there is no trusted signed copy of this project's config (the project key or its backup is missing or replaced).")
		fmt.Fprintln(stdout, "  The on-disk values below are NOT trusted and will be replaced by the safe defaults shown on the right;")
		fmt.Fprintln(stdout, "  re-apply any setting you really want afterwards with the normal `sen` commands.")
	}
	fmt.Fprintln(stdout, "Changes (on-disk .sen/config.json -> config to be signed):")
	diff := configFieldDiff(onDiskRaw, repaired)
	if len(diff) == 0 {
		fmt.Fprintln(stdout, "  (no field changes; signatures will be rewritten)")
	}
	for _, line := range diff {
		fmt.Fprintln(stdout, "  "+line)
	}

	// Bước 4: Xác nhận bằng mã ngẫu nhiên trên console điều khiển SAU khi người dùng đã thấy khác biệt.
	if err := confirmHuman(repairConfigReason); err != nil {
		return err
	}

	// Bước 5: Ký lại cấu hình, ký lại bản sao tự hành ở trạng thái tắt và lưu trữ nhật ký tamper.
	if err := workspace.SaveSignedConfig(root, repaired); err != nil {
		return err
	}
	if err := bridge.RecordAutonomyMirror(root, false); err != nil {
		return err
	}
	archived := bridge.ArchiveHarnessTamper(root)
	fmt.Fprintf(stdout, "Re-signed .sen/config.json (autonomy=off). Archived %d tamper log file(s).\n", len(archived))
	for _, a := range archived {
		fmt.Fprintf(stdout, "  archived: %s\n", a)
	}
	fmt.Fprintln(stdout, "Run `sen doctor` and `sen verify` to confirm hooks and config are clean; turn autonomy back on only with `sen status --autonomy on`.")
	return nil
}

// safeRepairedConfig ép các giá trị an toàn lên cấu hình nền: autonomy off (nonce mới), express off và điền bù mặc định v1.4.
func safeRepairedConfig(root string, st *storage.Store, base Config) (Config, error) {
	cfg := base
	nonce, err := newAutonomyNonce()
	if err != nil {
		return Config{}, err
	}
	cfg.Autonomy = "off"
	cfg.AutonomyNonce = nonce
	cfg.ExpressMode = false
	cfg.Version = "1.4"
	if len(cfg.AllowedBinaries) == 0 {
		cfg.AllowedBinaries = verify.DefaultAllowedBinaries()
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 120
	}
	if strings.TrimSpace(cfg.DomainProfile) == "" {
		cfg.DomainProfile = "auto"
	}
	if len(cfg.ProjectVerifyCmd) == 0 {
		cfg.ProjectVerifyCmd = detectDefaultVerifyCmd(root, workspace.ResolveDomainProfile(root, cfg.DomainProfile))
	}
	for _, f := range []*string{&cfg.GovernanceMode, &cfg.SEOStandard, &cfg.CommentStandard, &cfg.WebGuardStandard, &cfg.ResponseLanguage} {
		if strings.TrimSpace(*f) == "" {
			*f = "auto"
		}
	}
	if cfg.MaxCIRepairRounds <= 0 {
		cfg.MaxCIRepairRounds = 3
	}
	if st != nil {
		if proj, _ := st.GetSSDSProject(); proj != nil {
			cfg.ProjectID = proj.ProjectID
			if strings.TrimSpace(proj.AppliedSSDSVersion) != "" {
				cfg.SSDSVersion = proj.AppliedSSDSVersion
			}
		}
	}
	if strings.TrimSpace(cfg.SSDSVersion) == "" {
		cfg.SSDSVersion = ssds.BundledLatestVersion
	}
	return cfg, nil
}

// configFieldDiff so sánh từng trường cấp cao nhất giữa JSON trên đĩa (có thể hỏng/vắng) và cấu hình sẽ ký.
func configFieldDiff(onDiskRaw []byte, next Config) []string {
	before := map[string]any{}
	if len(onDiskRaw) > 0 {
		if json.Unmarshal(onDiskRaw, &before) != nil {
			before = map[string]any{"<unparseable>": string(onDiskRaw)}
		}
	}
	after := map[string]any{}
	if raw, err := json.Marshal(next); err == nil {
		_ = json.Unmarshal(raw, &after)
	}
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	var sorted []string
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var out []string
	for _, k := range sorted {
		b, okB := before[k]
		a, okA := after[k]
		bj, _ := json.Marshal(b)
		aj, _ := json.Marshal(a)
		switch {
		case okB && !okA:
			out = append(out, fmt.Sprintf("- %s: %s", k, bj))
		case !okB && okA:
			out = append(out, fmt.Sprintf("+ %s: %s", k, aj))
		case string(bj) != string(aj):
			out = append(out, fmt.Sprintf("~ %s: %s -> %s", k, bj, aj))
		}
	}
	return out
}
