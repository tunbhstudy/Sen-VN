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
func runRepairConfig(root string, st *storage.Store, stdout io.Writer, keepCurrent bool) error {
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
	// `--keep-current` (review lần cuối, R1): người dùng chọn giữ tệp hiện tại có chữ ký HMAC hợp lệ (ví dụ do Sen v1.10.0 ghi,
	// không có số thế hệ) thay vì bản sao; vẫn hiện khác biệt và hỏi mã như thường.
	hmacValid, hvErr := workspace.ReadHMACValidConfig(root)
	var base Config
	source := ""
	untrusted := false
	switch {
	case keepCurrent:
		if hvErr != nil {
			return fmt.Errorf("refused: --keep-current needs a .sen/config.json with a valid signature: %v", hvErr)
		}
		base, source = *hmacValid, "current .sen/config.json kept by you (signature valid, generation/backup check overridden)"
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
	if !keepCurrent && verifyErr != nil && hvErr == nil {
		fmt.Fprintln(stdout, "The current .sen/config.json has a valid signature but did not pass the generation/backup check. If you wrote it yourself")
		fmt.Fprintln(stdout, "  (for example with an older Sen), abort here and run `sen status --repair-config --keep-current` to keep it instead.")
	}
	fmt.Fprintln(stdout, "Changes (on-disk .sen/config.json -> config to be signed):")
	diff := configFieldDiff(onDiskRaw, repaired)
	if len(diff) == 0 {
		fmt.Fprintln(stdout, "  (no field changes; signatures will be rewritten)")
	}
	for _, line := range diff {
		fmt.Fprintln(stdout, "  "+line)
	}
	// `--keep-current` (Kiểm R1, P2): diff trên gần như rỗng vì nền chính là tệp trên đĩa; người dùng cần thấy cái giá so với
	// trạng thái tin cậy cuối (bản sao đã ký ngoài workspace), kèm đánh dấu rõ trường bị nới lỏng, TRƯỚC khi hỏi mã.
	if keepCurrent {
		printKeepCurrentTrustDiff(root, repaired, stdout)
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

// printKeepCurrentTrustDiff in khác biệt "bản sao đã ký gần nhất -> config sẽ ký" và liệt kê từng trường bị nới lỏng với nhãn
// LOOSENED; không có bản sao xác minh được thì nói rõ là không so được với trạng thái tin cậy.
func printKeepCurrentTrustDiff(root string, repaired Config, stdout io.Writer) {
	bak, _, bErr := workspace.ReadSignedConfigBackup(root)
	if bErr != nil || bak == nil {
		fmt.Fprintln(stdout, "No verifiable signed backup exists, so the file you keep cannot be compared with the last trusted state.")
		return
	}
	bakRaw, _ := json.Marshal(bak)
	fmt.Fprintln(stdout, "Changes against the last trusted state (last signed backup -> config to be signed):")
	trustDiff := configFieldDiff(bakRaw, repaired)
	if len(trustDiff) == 0 {
		fmt.Fprintln(stdout, "  (no field changes)")
	}
	for _, line := range trustDiff {
		fmt.Fprintln(stdout, "  "+line)
	}
	loosened := loosenedConfigFields(*bak, repaired)
	if len(loosened) == 0 {
		fmt.Fprintln(stdout, "No setting is looser than in the last signed backup.")
		return
	}
	fmt.Fprintf(stdout, "WARNING: keeping the current file LOOSENS %d setting(s) compared with the last signed backup:\n", len(loosened))
	for _, l := range loosened {
		fmt.Fprintln(stdout, "  LOOSENED "+l)
	}
	fmt.Fprintln(stdout, "  If you did not make these changes yourself, abort and run `sen status --repair-config` without --keep-current.")
}

// acceptHooksReason là lý do hiển thị trong thử thách xác nhận của `--accept-hooks`.
const acceptHooksReason = "Sen Autonomy Gate: sign the non-Sen hooks listed above via `sen status --accept-hooks`; they will no longer be reported as tamper and keep full power over tool calls (any new or changed hook, or a changed target exe/script, is reported again)."

// runAcceptHooks cài đặt `sen status --accept-hooks` (review delta, D1): lối DUY NHẤT để ký nhận hook không phải của Sen
// (PreToolUse/PermissionRequest của công cụ khác). Chỉ chạy ở terminal tương tác ngoài mission, hiện đầy đủ từng hook (tệp,
// sự kiện, matcher, lệnh kèm đối số, tệp exe/script đích và băm nội dung) TRƯỚC khi hỏi mã xác nhận, rồi chỉ ký đúng những
// hook đã hiện mà vẫn còn y nguyên lúc ký.
func runAcceptHooks(root string, stdout io.Writer) error {
	// Bước 1: Phòng thủ chiều sâu ngoài cổng enforceHumanGate: không TTY hoặc trong mission thì từ chối.
	if !stdinIsTerminal() || insideMission() {
		return fmt.Errorf("refused: `sen status --accept-hooks` must be typed by the human in an interactive terminal (not by an AI agent, script, or mission)")
	}
	// Bước 2: Liệt kê đầy đủ, không cắt ngắn, để người dùng thấy chính xác lệnh nào sẽ được tin.
	hooks := bridge.ListForeignHooks(root)
	if len(hooks) == 0 {
		fmt.Fprintln(stdout, "No non-Sen PreToolUse/PermissionRequest hooks found in the Claude Code/Codex settings Sen checks; nothing to sign.")
		return nil
	}
	pending := 0
	fmt.Fprintf(stdout, "Non-Sen hooks that will be signed (%d). A signed hook keeps full power: a PreToolUse hook can rewrite tool calls after Sen's check, a PermissionRequest hook can approve what Sen asked you about.\n", len(hooks))
	for i, h := range hooks {
		state := "NEW"
		if h.Acknowledged {
			state = "already signed"
		} else {
			pending++
		}
		matcher := h.Matcher
		if matcher == "" {
			matcher = "(none)"
		}
		fmt.Fprintf(stdout, "\n[%d] %s — %s, matcher %s [%s]\n", i+1, h.File, h.Event, matcher, state)
		fmt.Fprintf(stdout, "    command: %s\n", h.Command)
		if len(h.Targets) == 0 {
			fmt.Fprintln(stdout, "    target exe/script: (none resolved)")
		}
		for _, t := range h.Targets {
			fmt.Fprintf(stdout, "    target exe/script: %s\n", t)
		}
	}
	fmt.Fprintf(stdout, "\n%d new, %d already signed. Hooks not in this list (including ones removed since) will not be signed.\n", pending, len(hooks)-pending)

	// Bước 3: Mã challenge trên console thật SAU khi đã hiện danh sách.
	if err := confirmHuman(acceptHooksReason); err != nil {
		return err
	}

	// Bước 4: Ký đúng các hook đã hiện mà vẫn còn y nguyên lúc ký.
	signed, err := bridge.AcknowledgeForeignHooks(root, hooks)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Signed %d non-Sen hook(s).", len(signed))
	if len(signed) < len(hooks) {
		fmt.Fprintf(stdout, " %d hook(s) changed or disappeared while you were confirming and were NOT signed; re-run `sen status --accept-hooks` to review them.", len(hooks)-len(signed))
	}
	fmt.Fprintln(stdout)
	if bridge.HarnessTamperEvents(root) > 0 {
		fmt.Fprintln(stdout, "The harness tamper log still holds earlier events; once `sen doctor` shows no current hook problem, run `sen init` yourself in this terminal to archive it.")
	}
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
	// Điền bù các trường trống bằng giá trị mặc định chặt nhất; mã dự án và phiên bản SSDS lấy lại từ sổ cái nếu có.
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
	// Hợp hai tập khóa rồi sắp xếp để danh sách khác biệt hiện ra ổn định: "-" bị bỏ, "+" thêm mới, "~" đổi giá trị.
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
