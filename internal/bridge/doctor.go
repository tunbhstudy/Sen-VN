// Tệp doctor.go cung cấp công cụ chẩn đoán sức khỏe cài đặt/dự án (`sen doctor`) và gỡ cài đặt hook sạch sẽ (`sen uninstall`).
package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/archive"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// DoctorCheck biểu diễn một hạng mục kiểm tra trong báo cáo `sen doctor`.
type DoctorCheck struct {
	Name    string
	Status  string // PASS | WARN | FAIL
	Detail  string
	FixHint string
}

// DoctorReport tổng hợp toàn bộ kết quả chẩn đoán cài đặt, khóa HMAC, hook và sao lưu hội thoại.
type DoctorReport struct {
	Checks []DoctorCheck
}

// HasFailure trả về true nếu có ít nhất một hạng mục đạt trạng thái FAIL.
func (r DoctorReport) HasFailure() bool {
	for _, c := range r.Checks {
		if c.Status == "FAIL" {
			return true
		}
	}
	return false
}

// RunDoctor kiểm tra toàn diện tệp nhị phân sen, PATH, thư mục khóa OS, chữ ký cấu hình, hook Harness, tamper log và rclone/archive.
func RunDoctor(root string) DoctorReport {
	var rep DoctorReport
	// Bước 1: Kiểm tra tệp nhị phân đang chạy và khả năng phân giải `sen` trên PATH.
	exe, exeErr := os.Executable()
	if exeErr != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Binary", Status: "WARN", Detail: exeErr.Error()})
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Binary", Status: "PASS", Detail: exe + " (v" + workspace.CurrentVersion + ")"})
	}
	if p, err := exec.LookPath("sen"); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "PATH", Status: "WARN", Detail: "`sen` not found on PATH", FixHint: "Run setup.cmd / ./setup.sh to install sen onto PATH"})
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "PATH", Status: "PASS", Detail: p})
	}

	// Bước 2: Kiểm tra thư mục khóa HMAC cấp hệ điều hành và chữ ký cấu hình dự án hiện tại.
	if cfgDir, err := workspace.TrustedUserConfigDir(); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "OS Key Dir", Status: "FAIL", Detail: err.Error()})
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "OS Key Dir", Status: "PASS", Detail: filepath.Join(cfgDir, "sen-vn", "keys")})
	}
	checkProjectLedgerAndHooks(root, &rep)

	// Bước 3: Kiểm tra cấu hình sao lưu hội thoại `sen archive` và công cụ đồng bộ `rclone`.
	if acfg, aErr := archive.LoadConfig(); aErr != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Archive Config", Status: "WARN", Detail: aErr.Error()})
	} else {
		rem := acfg.RcloneRemote
		if rem == "" {
			rem = "local-only"
		}
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Archive Config", Status: "PASS", Detail: fmt.Sprintf("enabled=%t idle=%.1fh dir=%s remote=%s", acfg.Enabled, acfg.IdleHours, acfg.Dir, rem)})
		if acfg.RcloneRemote != "" {
			if rcPath, rErr := exec.LookPath("rclone"); rErr != nil {
				rep.Checks = append(rep.Checks, DoctorCheck{Name: "Rclone", Status: "WARN", Detail: "rclone_remote set but `rclone` not on PATH", FixHint: "Install rclone (`winget install Rclone.Rclone`) and reopen terminal"})
			} else {
				rep.Checks = append(rep.Checks, DoctorCheck{Name: "Rclone", Status: "PASS", Detail: rcPath})
			}
		}
	}
	return rep
}

// checkProjectLedgerAndHooks kiểm tra chữ ký cấu hình, trạng thái hook và nhật ký can thiệp cho thư mục dự án root.
func checkProjectLedgerAndHooks(root string, rep *DoctorReport) {
	if strings.TrimSpace(root) == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(root, ".sen")); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Project Ledger", Status: "WARN", Detail: "not initialized in " + root, FixHint: "Run `sen init` inside project root"})
		return
	}
	// Kiểm tra chữ ký HMAC cấu hình dự án.
	if cfg, exists, err := workspace.VerifySignedConfig(root); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Signed Config", Status: "FAIL", Detail: err.Error(), FixHint: "Run `sen status --repair-config` yourself in an interactive terminal"})
	} else if exists && cfg != nil {
		prof := workspace.ResolveDomainProfile(root, cfg.DomainProfile)
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Signed Config", Status: "PASS", Detail: fmt.Sprintf("profile=%s autonomy=%q express=%t", prof, cfg.Autonomy, cfg.ExpressMode)})
	} else if reason := ConfigAbsenceTamperReason(root); reason != "" {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Signed Config", Status: "FAIL", Detail: ".sen/config.json was deleted while " + reason, FixHint: "Run `sen status --repair-config` yourself in an interactive terminal"})
	}
	if AgyHooksUseBareSenOnWindows(root) {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Antigravity Hook Path", Status: "FAIL", Detail: ".agents/hooks.json calls bare `sen`; cmd.exe runs hooks in .agents\\ and would prefer a sen.cmd/sen.exe placed there", FixHint: "Run `sen init` yourself in an interactive terminal from the installed sen.exe to pin its absolute path"})
	}
	// Kiểm tra tính toàn vẹn hook Harness và nhật ký can thiệp dính.
	if problems := CheckHarnessWiring(root); len(problems) > 0 {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Harness Hooks", Status: "FAIL", Detail: strings.Join(problems, "; "), FixHint: "Yourself in an interactive terminal: run `sen init` to restore Sen hooks; for non-Sen hooks you installed on purpose, run `sen status --accept-hooks` to review and sign them"})
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Harness Hooks", Status: "PASS", Detail: "wired harnesses clean (" + strings.Join(loadHarnessRecord(root), ",") + ")"})
	}
	if ev := HarnessTamperEvents(root); ev > 0 {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Tamper Log", Status: "FAIL", Detail: fmt.Sprintf("%d recorded event(s) blocking verify/done", ev), FixHint: "Fix the root cause, then yourself in PowerShell/Windows Terminal run `sen init` (hook tamper; after `sen status --accept-hooks` for intended non-Sen hooks) or `sen status --repair-config` (config tamper); both archive the log"})
	} else {
		rep.Checks = append(rep.Checks, DoctorCheck{Name: "Tamper Log", Status: "PASS", Detail: "0 events"})
	}
}

// FormatDoctorReport định dạng kết quả `sen doctor` thành danh sách dễ đọc kèm gợi ý sửa lỗi.
func FormatDoctorReport(rep DoctorReport) string {
	var b strings.Builder
	b.WriteString("=== SEN DOCTOR ===\n")
	for _, c := range rep.Checks {
		fmt.Fprintf(&b, "[%-4s] %-15s : %s\n", c.Status, c.Name, c.Detail)
		if c.FixHint != "" {
			fmt.Fprintf(&b, "       -> Fix: %s\n", c.FixHint)
		}
	}
	return b.String()
}

// UninstallOptions điều khiển phạm vi gỡ cài đặt hook/sổ cái của lệnh `sen uninstall`.
type UninstallOptions struct {
	Global      bool
	PurgeLedger bool
	Apply       bool
}

// UninstallSen gỡ bỏ sạch hook Sen khỏi dự án (và toàn cục nếu Global=true) mà giữ nguyên mọi hook khác của người dùng.
func UninstallSen(root string, opts UninstallOptions) ([]string, error) {
	var actions []string
	// Bước 1: Gỡ hook Sen khỏi .claude/settings.json, .codex/hooks.json và .agents/hooks.json trong dự án.
	if strings.TrimSpace(root) != "" {
		for _, rel := range []string{filepath.Join(".claude", "settings.json"), filepath.Join(".codex", "hooks.json")} {
			p := filepath.Join(root, rel)
			if changed, err := stripSenHooksFromClaudeFile(p, opts.Apply); err != nil {
				return actions, err
			} else if changed {
				actions = append(actions, "remove Sen hooks from "+filepath.ToSlash(rel))
			}
		}
		agyPath := filepath.Join(root, ".agents", "hooks.json")
		if changed, err := stripSenKeyFromAgyFile(agyPath, opts.Apply); err != nil {
			return actions, err
		} else if changed {
			actions = append(actions, "remove `sen-vn` hooks from .agents/hooks.json")
		}
		// Dọn bản ghi harness và bản sao ngoài workspace để không kích hoạt cảnh báo tamper sau khi gỡ.
		for _, f := range []string{harnessRecordPath(root), harnessMirrorPath(root, ".harness.json")} {
			if f != "" {
				if _, err := os.Stat(f); err == nil {
					if opts.Apply {
						_ = os.Remove(f)
					}
					actions = append(actions, "remove harness record "+f)
				}
			}
		}
		if opts.PurgeLedger {
			senDir := filepath.Join(root, ".sen")
			if _, err := os.Stat(senDir); err == nil {
				if opts.Apply {
					_ = os.RemoveAll(senDir)
				}
				actions = append(actions, "remove project ledger .sen/")
			}
		}
	}
	// Bước 2: Nếu --global, gỡ hook Antigravity toàn cục (~/.gemini/config/hooks.json) và tác vụ nền Windows Task Scheduler.
	if opts.Global {
		if home, err := workspace.TrustedUserHomeDir(); err == nil && home != "" {
			globalAgy := filepath.Join(home, ".gemini", "config", "hooks.json")
			if changed, sErr := stripSenKeyFromAgyFile(globalAgy, opts.Apply); sErr == nil && changed {
				actions = append(actions, "remove `sen-vn` hooks from "+globalAgy)
			}
		}
		if opts.Apply {
			if msg, uErr := archive.UninstallScheduler(); uErr == nil {
				actions = append(actions, msg)
			}
		} else {
			actions = append(actions, "uninstall archive background scheduler ("+archive.WindowsTaskName+")")
		}
	}
	return actions, nil
}

// stripSenHooksFromClaudeFile xóa các nhóm hook do Sen sinh ra trong tệp JSON kiểu Claude/Codex và giữ nguyên hook người dùng.
func stripSenHooksFromClaudeFile(path string, apply bool) (bool, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) || len(strings.TrimSpace(string(raw))) == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, nil
	}
	hooks, ok := doc["hooks"].(map[string]any)
	if !ok {
		return false, nil
	}
	// Lọc từng sự kiện, loại bỏ mọi nhóm có groupIsSenHook == true.
	changed := false
	for ev, val := range hooks {
		groups, ok := val.([]any)
		if !ok {
			continue
		}
		var kept []any
		for _, g := range groups {
			if groupIsSenHook(g) {
				changed = true
				continue
			}
			kept = append(kept, g)
		}
		if len(kept) == 0 {
			delete(hooks, ev)
		} else {
			hooks[ev] = kept
		}
	}
	if !changed || !apply {
		return changed, nil
	}
	doc["hooks"] = hooks
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	return true, os.WriteFile(path, append(data, '\n'), 0o644)
}

// stripSenKeyFromAgyFile xóa khóa "sen-vn" (và khóa cũ "sen-mvp") khỏi tệp hooks.json của Antigravity.
func stripSenKeyFromAgyFile(path string, apply bool) (bool, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) || len(strings.TrimSpace(string(raw))) == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, nil
	}
	// Kiểm tra sự tồn tại của khóa sen-vn/sen-mvp và ghi lại tệp sạch nếu đang ở chế độ thực thi (apply=true).
	_, hasNew := doc["sen-vn"]
	_, hasOld := doc["sen-mvp"]
	if !hasNew && !hasOld {
		return false, nil
	}
	if !apply {
		return true, nil
	}
	delete(doc, "sen-vn")
	delete(doc, "sen-mvp")
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return false, err
	}
	return true, os.WriteFile(path, append(data, '\n'), 0o644)
}
