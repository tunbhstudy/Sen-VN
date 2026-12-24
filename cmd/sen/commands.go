// Tệp commands.go cài đặt các lệnh khởi tạo dự án, tóm tắt ngữ cảnh đầu phiên và tiếp nhận yêu cầu (init, brief, intake).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// harnessTamperClearBlocker trả về lý do sen init không được xóa nhật ký can thiệp hook (rỗng nghĩa là được xóa).
func harnessTamperClearBlocker(wired bool) string {
	switch {
	case !wired:
		return "no harness hooks were written in this run (check --harness)"
	case insideMission():
		return "sen is running inside a mission, and only the human can clear it"
	case !stdinIsTerminal():
		return "stdin is not an interactive console (input redirected, Git Bash/mintty, or an AI agent); run `sen init` yourself in PowerShell, Windows Terminal, cmd or a Unix terminal"
	}
	return ""
}

// reportHarnessTamperClear xóa nhật ký can thiệp hook khi được phép và luôn in kết quả, để người dùng không tưởng nhầm là đã xóa (trước đây bỏ qua im lặng).
func reportHarnessTamperClear(root string, wired bool, stdout io.Writer) {
	events := bridge.HarnessTamperEvents(root)
	if events == 0 {
		return
	}
	if reason := harnessTamperClearBlocker(wired); reason != "" {
		fmt.Fprintf(stdout, "Harness tamper log NOT cleared (%d event(s)): %s. `sen verify` and `sen done` stay blocked until it is cleared.\n", events, reason)
		return
	}
	bridge.ClearHarnessTamper(root)
	// Xác nhận lại sau khi xóa: tệp bị khóa hoặc thiếu quyền thì báo lỗi thay vì báo thành công.
	if left := bridge.HarnessTamperEvents(root); left > 0 {
		fmt.Fprintf(stdout, "Harness tamper log NOT cleared: %d event(s) remain after the delete attempt (file locked or no permission).\n", left)
		return
	}
	fmt.Fprintf(stdout, "Harness tamper log cleared (%d event(s)). Re-run `sen verify` to confirm the hooks are clean now; a problem that is still present is recorded again.\n", events)
}

// cmdInit khởi tạo sổ cái .sen/state.db, cấu hình v1.4 (bảo toàn ssds_version đã ghim), cài đặt gói đồng hành và chụp __BASELINE__.
func cmdInit(cwd string, args []string, stdout io.Writer) error {
	reordered := reorderFlagsFirst(args, map[string]bool{
		"packs": true, "profile": true, "install-toolchain": true,
		"mode": true, "seo": true, "comments": true, "web-guard": true, "lang": true, "harness": true,
	})
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	harnessFlag := fs.String("harness", "all", "write hook wiring for: all|agy|claude|codex|none (comma-separated allowed)")
	fs.SetOutput(io.Discard)
	withCompanions := fs.Bool("with-companions", false, "report companion discovery")
	installCompanions := fs.Bool("install-companions", false, "install default companion skills")
	packsFlag := fs.String("packs", "", "list | all | comma-separated pack names")
	toolchainFlag := fs.String("install-toolchain", "", "list | auto | comma-separated toolchains (go,node,python,ffmpeg)")
	profileFlag := fs.String("profile", "auto", "auto|code|web|video|media|docs")
	modeFlag := fs.String("mode", "auto", "governance mode: auto|personal|enterprise")
	seoFlag := fs.String("seo", "auto", "web SEO standard: auto|on|off")
	commentsFlag := fs.String("comments", "auto", "code comment standard: auto|on|off")
	webGuardFlag := fs.String("web-guard", "auto", "web anti-inspect source guard: auto|on|off")
	langFlag := fs.String("lang", "auto", "response language lock: auto|vi|en")
	expressFlag := fs.Bool("express", false, "enable autonomous express mode")
	updateFlag := fs.Bool("update", false, "check Sen-VN & upstream reference updates and sync pinned packages")
	workspaceLayout := fs.Bool("workspace-layout", false, "scaffold canonical multi-project Workspace (Platform, Projects, References, Scratch, .agents)")
	syncUpstream := fs.Bool("sync-upstream", false, "fast-forward References/* Git repos and sync verified companions (requires human force_ask)")
	agyHooks := fs.Bool("agy-hooks", false, "write .agents/hooks.json")
	overwriteAgents := fs.Bool("overwrite-agents", false, "overwrite AGENTS.md")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	// Hỗ trợ tra cứu nhanh danh mục gói kỹ năng hoặc toolchain mà không cần tạo sổ cái .sen.
	if strings.EqualFold(strings.TrimSpace(*packsFlag), "list") {
		fmt.Fprint(stdout, bridge.FormatPacksCatalog())
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(*toolchainFlag), "list") {
		fmt.Fprint(stdout, bridge.FormatToolchainsCatalog())
		return nil
	}
	// Xử lý dựng khung Workspace đa dự án (--workspace-layout) và đồng bộ kho tham chiếu (--sync-upstream) mà không tạo .sen/state.db ở gốc mẹ.
	if *workspaceLayout {
		absTarget, aErr := filepath.Abs(cwd)
		if aErr != nil {
			absTarget = cwd
		}
		return runScaffoldWorkspaceLayout(absTarget, *installCompanions, *packsFlag, stdout)
	}
	root := resolveProjectRoot(cwd)
	if *syncUpstream {
		return bridge.SyncUpstreamRepositories(context.Background(), root, stdout)
	}
	if *updateFlag && !*installCompanions && strings.TrimSpace(*packsFlag) == "" && strings.TrimSpace(*toolchainFlag) == "" {
		return bridge.RunWorkspaceUpdate(context.Background(), root, stdout)
	}

	// Xác thực các cờ cấu hình v1.4 (--mode, --seo, --comments, --lang) trước khi khởi tạo sổ cái.
	modeVal, err := validateGovernanceMode(*modeFlag)
	if err != nil {
		return err
	}
	seoVal, err := validateTriStateFlag("seo", *seoFlag)
	if err != nil {
		return err
	}
	cmtVal, err := validateTriStateFlag("comments", *commentsFlag)
	if err != nil {
		return err
	}
	wgVal, err := validateTriStateFlag("web-guard", *webGuardFlag)
	if err != nil {
		return err
	}
	langVal, err := workspace.NormalizeResponseLanguage(*langFlag)
	if err != nil {
		return err
	}

	cfg, err := ensureInitWorkspace(root, fs, *profileFlag, modeVal, seoVal, cmtVal, wgVal, langVal, *expressFlag, *overwriteAgents)
	if err != nil {
		return err
	}
	// Cài đặt toolchain, gói kỹ năng đồng hành, cập nhật bản mới và đồng bộ tệp hook Antigravity nếu được yêu cầu.
	if strings.TrimSpace(*toolchainFlag) != "" {
		if _, err := bridge.InstallToolchains(context.Background(), root, *toolchainFlag, stdout); err != nil {
			return err
		}
	}
	if *installCompanions || strings.TrimSpace(*packsFlag) != "" {
		if _, err := bridge.InstallCompanionsAndPacks(
			context.Background(), root, *installCompanions, *packsFlag, stdout,
		); err != nil {
			return err
		}
	}
	if *updateFlag {
		if err := bridge.RunWorkspaceUpdate(context.Background(), root, stdout); err != nil {
			return err
		}
	}

	comp := bridge.DetectCompanions(root)
	// Chỉ người dùng ở terminal thật (ngoài mission) mới chọn/đổi được đường dẫn sen ghim vào hook; agent chạy init thì giữ ghim cũ.
	bridge.AllowHookPinChange(harnessTamperClearBlocker(true) == "")
	if *agyHooks || comp.AntigravityEnv {
		if err := bridge.WriteAntigravityHooksFile(filepath.Join(root, ".agents", "hooks.json")); err != nil {
			return err
		}
	}
	// Nối Sen vào các Harness AI (Claude Code, Codex, Antigravity) để chuyển đổi qua lại không cần cấu hình lại.
	wired, touched, hErr := bridge.WriteHarnessWiring(root, *harnessFlag)
	if hErr != nil {
		return hErr
	}
	// Hook không phải của Sen KHÔNG được ký nhận ở đây (review delta, D1): init chỉ nhắc, người dùng tự xem và ký bằng
	// `sen status --accept-hooks` (TTY + mã challenge, hiện lệnh đầy đủ và tệp exe/script trước khi ký).
	pendingForeign := 0
	for _, h := range bridge.ListForeignHooks(root) {
		if !h.Acknowledged {
			pendingForeign++
		}
	}
	if pendingForeign > 0 {
		fmt.Fprintf(stdout, "Found %d non-Sen PreToolUse/PermissionRequest hook(s) that are not acknowledged; they are reported as tamper. If you installed them on purpose, review and sign them yourself with `sen status --accept-hooks` in an interactive terminal.\n", pendingForeign)
	}
	// Chỉ người dùng ở terminal thật (ngoài mission) mới xóa được nhật ký can thiệp hook; agent chạy lại init chỉ khôi phục hook, không xóa dấu vết.
	reportHarnessTamperClear(root, len(wired) > 0, stdout)
	if len(touched) > 0 {
		// CLAUDE.md do chính sen init sinh ra -> nâng __BASELINE__ để không bị coi là tệp lạ ngoài phạm vi.
		if st, oErr := storage.Open(filepath.Join(root, ".sen", "state.db")); oErr == nil {
			if snaps, _ := st.GetSnapshots(workspace.BaselineTaskID); len(snaps) > 0 {
				_ = workspace.AdvanceBaseline(st, root, touched)
			}
			_ = st.Close()
		}
	}
	if len(wired) > 0 {
		fmt.Fprintf(stdout, "Harness hooks: %s\n", strings.Join(wired, ", "))
	}
	resolvedProf := workspace.ResolveDomainProfile(root, cfg.DomainProfile)
	fmt.Fprintf(stdout, "Initialized Sen-VN v%s in %s [profile=%s ssds=%s express=%t]\n",
		workspace.CurrentVersion, root, resolvedProf, cfg.SSDSVersion, cfg.ExpressMode)
	if *withCompanions || *installCompanions || comp.AntigravityEnv {
		fmt.Fprintf(stdout, "Companions: %s\n", comp.FormatCompact())
	}
	return nil
}

// runScaffoldWorkspaceLayout tạo cấu trúc 5 phân khu chuẩn cho Workspace đa dự án và đồng bộ gói đồng hành vào .agents/ gốc.
func runScaffoldWorkspaceLayout(targetRoot string, installRemoteCompanions bool, packsCSV string, stdout io.Writer) error {
	// Bước 1: Tạo các thư mục phân khu chuẩn (Platform, Projects, References, Scratch, .agents) và tệp .sen-workspace.json.
	created, err := workspace.ScaffoldWorkspaceLayout(targetRoot)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Scaffolded Sen-VN Umbrella Workspace in %s (created=%d)\n", targetRoot, len(created))
	for _, c := range created {
		fmt.Fprintf(stdout, "  [+] %s\n", c)
	}
	// Bước 2: Ưu tiên đồng bộ gói đồng hành sẵn có từ References/Companions sang .agents/ gốc, sau đó cài bổ sung nếu yêu cầu.
	if _, sErr := bridge.SyncCompanionsFromReferences(targetRoot, false, stdout); sErr != nil {
		return sErr
	}
	if installRemoteCompanions || strings.TrimSpace(packsCSV) != "" {
		if _, iErr := bridge.InstallCompanionsAndPacks(context.Background(), targetRoot, installRemoteCompanions, packsCSV, stdout); iErr != nil {
			return iErr
		}
	}
	fmt.Fprintf(stdout, "Companions: %s\n", bridge.DetectCompanions(targetRoot).FormatCompact())
	return nil
}

// validateGovernanceMode chuẩn hóa và kiểm tra giá trị --mode thuộc tập auto, personal hoặc enterprise.
func validateGovernanceMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "auto", nil
	}
	switch v {
	case "auto", "personal", "enterprise":
		return v, nil
	default:
		return "", fmt.Errorf("invalid --mode %q: must be auto, personal, or enterprise", raw)
	}
}

// validateTriStateFlag chuẩn hóa và kiểm tra giá trị cờ tiêu chuẩn thuộc tập auto, on hoặc off.
func validateTriStateFlag(name, raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "auto", nil
	}
	switch v {
	case "auto", "on", "off":
		return v, nil
	default:
		return "", fmt.Errorf("invalid --%s %q: must be auto, on, or off", name, raw)
	}
}

// ensureInitWorkspace tạo thư mục .sen, mở SQLite state.db, lưu cấu hình có chữ ký (gồm web_guard_standard), tự gia cố .gitignore trên kho Git, ghi AGENTS.md và chụp __BASELINE__.
func ensureInitWorkspace(cwd string, fs *flag.FlagSet, profileVal, modeVal, seoVal, cmtVal, wgVal, langVal string, expressVal, overwriteAgents bool) (Config, error) {
	prof, err := workspace.ValidateDomainProfile(profileVal)
	if err != nil {
		return Config{}, err
	}
	if err := os.MkdirAll(filepath.Join(cwd, ".sen", "snapshots"), 0o755); err != nil {
		return Config{}, err
	}
	st, err := storage.Open(filepath.Join(cwd, ".sen", "state.db"))
	if err != nil {
		return Config{}, err
	}
	defer st.Close()

	// Lưu cấu hình đã ký HMAC kèm response_language, web_guard_standard và bảo toàn ssds_version đã ghim.
	cfg, err := upsertInitConfigV14(cwd, st, prof, flagVisited(fs, "profile"), modeVal, flagVisited(fs, "mode"), seoVal, flagVisited(fs, "seo"), cmtVal, flagVisited(fs, "comments"), wgVal, flagVisited(fs, "web-guard"), langVal, flagVisited(fs, "lang"), expressVal, flagVisited(fs, "express"))
	if err != nil {
		return Config{}, err
	}
	agentsPath := filepath.Join(cwd, "AGENTS.md")
	wroteAgents := false
	if overwriteAgents || !fileExists(agentsPath) {
		if err := os.WriteFile(agentsPath, []byte(bridge.RenderAgentsMD()), 0o644); err != nil {
			return Config{}, err
		}
		wroteAgents = true
	}
	// Trên kho Git không có task OPEN, tự bổ sung các quy tắc bỏ qua rác Sen/AI/cache vào .gitignore (CI-CLEAN-01).
	tasks, _ := st.ListTasks()
	hasOpen := false
	for _, t := range tasks {
		if t.Status == "OPEN" {
			hasOpen = true
			break
		}
	}
	wroteGitignore := false
	if !hasOpen {
		wfTier := ""
		if proj, _ := st.GetSSDSProject(); proj != nil {
			wfTier = proj.WorkflowTier
		} else if strings.EqualFold(cfg.GovernanceMode, "personal") {
			wfTier = "WF_FAST"
		}
		if added, giErr := verify.EnsureGitignoreHygiene(cwd, wfTier); giErr == nil && len(added) > 0 {
			wroteGitignore = true
		}
	}
	existingBase, _ := st.GetSnapshots(workspace.BaselineTaskID)
	if !hasOpen && len(existingBase) == 0 {
		if err := workspace.CaptureBaseline(st, cwd); err != nil {
			return Config{}, err
		}
	} else if !hasOpen && len(existingBase) > 0 {
		var advance []string
		if wroteAgents {
			advance = append(advance, "AGENTS.md")
		}
		if wroteGitignore {
			advance = append(advance, ".gitignore")
		}
		if len(advance) > 0 {
			_ = workspace.AdvanceBaseline(st, cwd, advance)
		}
	}
	return cfg, nil
}

// upsertInitConfig giữ chữ ký tương thích ngược cho các lệnh nội bộ và ủy quyền sang upsertInitConfigV14.
func upsertInitConfig(cwd string, st *storage.Store, prof string, profVisited, expressVal, expressVisited bool) (Config, error) {
	return upsertInitConfigV14(cwd, st, prof, profVisited, "auto", false, "auto", false, "auto", false, "auto", false, "auto", false, expressVal, expressVisited)
}

// upsertInitConfigV14 khởi tạo mới hoặc cập nhật .sen/config.json kèm cấu hình Dual-Mode/SEO/Comment/WebGuard/Language và bảo toàn ssds_version đã ghim.
func upsertInitConfigV14(cwd string, st *storage.Store, prof string, profVisited bool, modeVal string, modeVisited bool, seoVal string, seoVisited bool, cmtVal string, cmtVisited bool, wgVal string, wgVisited bool, langVal string, langVisited bool, expressVal, expressVisited bool) (Config, error) {
	cfgPath := filepath.Join(cwd, ".sen", "config.json")
	sumPath := filepath.Join(cwd, ".sen", "config.sha256")
	// Nếu dự án đã có cấu hình ký sẵn: nạp lại và chỉ cập nhật các cờ người dùng truyền tường minh.
	hmacPath := filepath.Join(cwd, ".sen", "config.hmac")
	if fileExists(cfgPath) || fileExists(sumPath) || fileExists(hmacPath) {
		cfg, err := loadConfig(cwd)
		if err != nil {
			bridge.RecordHarnessTamper(cwd, []string{"sen init found an unverifiable .sen/config.json: " + err.Error()})
			return Config{}, fmt.Errorf("%w; sen init does not re-sign a tampered config — run `sen status --repair-config` yourself in an interactive terminal", err)
		}
		before := cfg
		if profVisited {
			cfg.DomainProfile = prof
			cfg.ProjectVerifyCmd = detectDefaultVerifyCmd(cwd, workspace.ResolveDomainProfile(cwd, prof))
		}
		if modeVisited {
			cfg.GovernanceMode = modeVal
		}
		if seoVisited {
			cfg.SEOStandard = seoVal
		}
		if cmtVisited {
			cfg.CommentStandard = cmtVal
		}
		if wgVisited {
			cfg.WebGuardStandard = wgVal
		}
		if langVisited {
			cfg.ResponseLanguage = langVal
		}
		if expressVisited {
			cfg.ExpressMode = expressVal
		}
		// Bảo toàn phiên bản SSDS đã ghim và điền bù giá trị mặc định cho các trường mới của v1.4.
		if proj, _ := st.GetSSDSProject(); proj != nil {
			if strings.TrimSpace(cfg.SSDSVersion) == "" {
				cfg.SSDSVersion = proj.AppliedSSDSVersion
			}
			if strings.TrimSpace(cfg.ProjectID) == "" {
				cfg.ProjectID = proj.ProjectID
			}
		}
		if strings.TrimSpace(cfg.SSDSVersion) == "" {
			cfg.SSDSVersion = ssds.BundledLatestVersion
		}
		if strings.TrimSpace(cfg.GovernanceMode) == "" {
			cfg.GovernanceMode = "auto"
		}
		if strings.TrimSpace(cfg.SEOStandard) == "" {
			cfg.SEOStandard = "auto"
		}
		if strings.TrimSpace(cfg.CommentStandard) == "" {
			cfg.CommentStandard = "auto"
		}
		if strings.TrimSpace(cfg.WebGuardStandard) == "" {
			cfg.WebGuardStandard = "auto"
		}
		if strings.TrimSpace(cfg.ResponseLanguage) == "" {
			cfg.ResponseLanguage = "auto"
		}
		cfg.Version = "1.4"
		// Hạ governance/tắt chuẩn kiểm/bật express/đổi hồ sơ lỏng hơn trên cấu hình đã ký cần người ở terminal và mã xác nhận,
		// không phụ thuộc hook hay chế độ tự hành (Kiểm R1, P1). project_verify_cmd do Sen tự dò lại theo hồ sơ nên không tính riêng.
		cmp := cfg
		cmp.ProjectVerifyCmd = before.ProjectVerifyCmd
		if err := requireHumanForLoosening("`sen init`", loosenedConfigFields(before, cmp)); err != nil {
			return Config{}, err
		}
		return cfg, saveConfig(cwd, cfg)
	}
	// Cấu hình vắng mặt nhưng dự án còn dấu vết đã ký (khóa, bản sao, hồ sơ SSDS): coi là bị xóa trộm. Agent/script/mission
	// không được dựng lại cấu hình mặc định (sẽ gỡ mất thiết lập chặt); chỉ người dùng ở terminal xác nhận mã mới được làm.
	if reason := bridge.ConfigAbsenceTamperReason(cwd); reason != "" {
		bridge.RecordHarnessTamper(cwd, []string{"sen init found .sen/config.json deleted while " + reason})
		if !stdinIsTerminal() || insideMission() {
			return Config{}, fmt.Errorf("refused: .sen/config.json was deleted while %s (tampering suspected); sen init will not recreate it from a non-interactive session — run `sen status --repair-config` yourself in an interactive terminal", reason)
		}
		if err := confirmHuman("Sen Autonomy Gate: .sen/config.json was deleted while " + reason + "; confirm re-creating a fresh default config with `sen init` (prefer `sen status --repair-config` to restore the last signed config)."); err != nil {
			return Config{}, err
		}
	}
	// Khởi tạo mới hoàn toàn cấu hình v1.4 với phiên bản SSDS mới nhất và ký SHA-256 + HMAC-SHA256.
	resolved := workspace.ResolveDomainProfile(cwd, prof)
	pinnedVer := ssds.BundledLatestVersion
	projID := ""
	if proj, _ := st.GetSSDSProject(); proj != nil {
		if strings.TrimSpace(proj.AppliedSSDSVersion) != "" {
			pinnedVer = proj.AppliedSSDSVersion
		}
		projID = proj.ProjectID
	}
	cfg := Config{
		Version:           "1.4",
		SSDSVersion:       pinnedVer,
		ProjectID:         projID,
		AllowedBinaries:   verify.DefaultAllowedBinaries(),
		ResponseLanguage:  langVal,
		ProjectVerifyCmd:  detectDefaultVerifyCmd(cwd, resolved),
		TimeoutSeconds:    120,
		ExpressMode:       expressVal,
		DomainProfile:     prof,
		GovernanceMode:    modeVal,
		SEOStandard:       seoVal,
		CommentStandard:   cmtVal,
		WebGuardStandard:  wgVal,
		MaxCIRepairRounds: 3,
	}
	return cfg, saveConfig(cwd, cfg)
}

// cmdBrief xuất bản tóm tắt ngắn (<250 token) cho đầu phiên làm việc hoặc chạy bộ chuyển đổi JSON hook của Antigravity.
func cmdBrief(cwd string, args []string, stdin io.Reader, stdout io.Writer) error {
	reordered := reorderFlagsFirst(args, map[string]bool{"path": true, "harness": true})
	fs := flag.NewFlagSet("brief", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	targetPath := fs.String("path", "", "filter rules by path")
	hookMode := fs.Bool("hook", false, "run JSON hook mode (Antigravity / Claude Code / Codex)")
	harnessFlag := fs.String("harness", "auto", "hook protocol: auto|agy|claude|codex")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	// Chế độ hook: chuyển tiếp payload JSON sang bộ chuyển đổi đa Harness; ngược lại in bản tóm tắt cho người/AI đọc.
	root := resolveProjectRoot(cwd)
	if *hookMode {
		fallbackEvent := ""
		if len(fs.Args()) > 0 {
			fallbackEvent = fs.Args()[0]
		}
		return runHookBrief(root, fallbackEvent, *harnessFlag, stdin, stdout)
	}

	var st *storage.Store
	if fileExists(filepath.Join(root, ".sen", "state.db")) {
		var err error
		st, err = storage.Open(filepath.Join(root, ".sen", "state.db"))
		if err != nil {
			return err
		}
		defer st.Close()
	}
	fmt.Fprint(stdout, bridge.FormatBrief(st, root, *targetPath))
	return nil
}

// runHookBrief nhận diện Harness (cờ --harness hoặc payload), trả nhanh "cho qua" đúng schema với tool chỉ đọc và chuyển payload còn lại sang HandleHarnessHook trên dự án gần nhất.
func runHookBrief(root, fallbackEvent, harnessFlag string, stdin io.Reader, stdout io.Writer) error {
	// Bước 1: Đọc toàn bộ payload stdin một lần (dùng lại cho cả fast-path lẫn bộ xử lý đầy đủ).
	var rawBuf []byte
	if stdin != nil {
		rawBuf, _ = io.ReadAll(stdin)
	}
	var probe struct {
		HookEventName    string   `json:"hookEventName"`
		HookEventNameAlt string   `json:"hook_event_name"`
		Cwd              string   `json:"cwd"`
		WorkspacePaths   []string `json:"workspacePaths"`
		ToolName         string   `json:"toolName"`
		ToolNameAlt      string   `json:"tool_name"`
		ToolCall         *struct {
			Name string `json:"name"`
		} `json:"toolCall"`
	}
	// Bước 2: Nhận diện Harness, fast-path cho công cụ chỉ đọc và xác định thư mục dự án từ cwd/workspacePaths.
	harness := bridge.DetectHarness(harnessFlag, rawBuf)
	if len(rawBuf) > 0 {
		if err := json.Unmarshal(rawBuf, &probe); err == nil {
			ev := strings.TrimSpace(probe.HookEventName)
			if ev == "" {
				ev = strings.TrimSpace(probe.HookEventNameAlt)
			}
			if ev == "" {
				ev = strings.TrimSpace(fallbackEvent)
			}
			if ev == "PreToolUse" {
				tName := strings.TrimSpace(probe.ToolName)
				if tName == "" {
					tName = strings.TrimSpace(probe.ToolNameAlt)
				}
				if tName == "" && probe.ToolCall != nil {
					tName = strings.TrimSpace(probe.ToolCall.Name)
				}
				if tName != "" && !bridge.IsGuardedPreToolUseTool(tName) {
					return json.NewEncoder(stdout).Encode(bridge.AllowResponseFor(harness))
				}
			}
		}
		if strings.TrimSpace(probe.Cwd) != "" {
			root = strings.TrimSpace(probe.Cwd)
		} else if len(probe.WorkspacePaths) > 0 && strings.TrimSpace(probe.WorkspacePaths[0]) != "" {
			root = strings.TrimSpace(probe.WorkspacePaths[0])
		}
	}
	// Bước 3: Mở sổ cái của dự án gần nhất (nếu có) rồi chạy lõi quyết định + lớp dịch Harness.
	effRoot, hasDB := workspace.ResolveNearestProjectRoot("", root)
	var st *storage.Store
	if hasDB {
		st, _ = storage.Open(filepath.Join(effRoot, ".sen", "state.db"))
		if st != nil {
			defer st.Close()
		}
	}
	return bridge.HandleHarnessHook(st, effRoot, fallbackEvent, harness, rawBuf, stdout)
}

// cmdIntake ghi nhận nguyên văn yêu cầu của người dùng (R1..Rn, R_sec, R_law), bật/tắt --express hoặc quản lý <= 20 luật dự án.
func cmdIntake(cwd string, args []string, stdout io.Writer) error {
	root := resolveProjectRoot(cwd)
	st, err := openExistingStore(root)
	if err != nil {
		return err
	}
	defer st.Close()

	reordered := reorderFlagsFirst(args, map[string]bool{
		"quote": true, "req": true, "rule": true, "glob": true, "replace": true, "delete": true,
	})
	fs := flag.NewFlagSet("intake", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	quote := fs.String("quote", "", "verbatim user quote")
	req := fs.String("req", "", "requirement summary")
	bugfix := fs.Bool("bugfix", false, "mark bugfix requirement")
	sec := fs.Bool("security", false, "anchor R_sec security requirement")
	vnLaw := fs.Bool("vn-law", false, "anchor R_law legal compliance requirement")
	express := fs.Bool("express", false, "toggle autonomous express mode")
	ruleText := fs.String("rule", "", "project rule text (<=20 max)")
	glob := fs.String("glob", "*", "rule path glob")
	replaceID := fs.Int64("replace", 0, "replace rule ID")
	deleteID := fs.Int64("delete", 0, "delete rule ID")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if err := applyExpressFlagIfVisited(root, fs, *express); err != nil {
		return err
	}

	effectiveQuote := strings.TrimSpace(*quote)
	if effectiveQuote == "" {
		if b, err := os.ReadFile(filepath.Join(root, ".sen", "last_prompt.txt")); err == nil {
			effectiveQuote = strings.TrimSpace(string(b))
		}
	}

	didRule, err := applyRuleIntake(st, *deleteID, *replaceID, *ruleText, effectiveQuote, *glob, stdout)
	if err != nil {
		return err
	}
	didReq, err := applyReqIntake(st, root, *req, effectiveQuote, *bugfix, *sec, *vnLaw, stdout)
	if err != nil {
		return err
	}
	if !didRule && !didReq && !flagVisited(fs, "express") {
		return errors.New("specify --req/--security/--vn-law, --rule/--delete, or --express")
	}
	return nil
}

// applyRuleIntake xử lý thêm mới, thay thế (--replace) hoặc xóa (--delete) luật dự án trong giới hạn <= 20 luật.
func applyRuleIntake(st *storage.Store, deleteID, replaceID int64, ruleText, quote, glob string, stdout io.Writer) (bool, error) {
	did := false
	// Review P1/P2 (B2): rule là guardrail người đặt; bảng rules không lưu nguồn gốc (agent cũng thêm được rule kèm --quote tùy ý),
	// nên không tách được rule của người một cách tin cậy. Vì vậy MỌI xóa/thay rule là nới lỏng: cần người ở terminal + mã.
	// Thêm rule mới thì không cần xác nhận.
	if deleteID > 0 || (replaceID > 0 && strings.TrimSpace(ruleText) != "") {
		rules, err := st.ListRules()
		if err != nil {
			return false, err
		}
		var changes []string
		for _, id := range []int64{deleteID, replaceID} {
			if id <= 0 || (id == replaceID && strings.TrimSpace(ruleText) == "") {
				continue
			}
			found := false
			for _, r := range rules {
				if r.ID == id {
					found = true
					verb := "deleted"
					if id == replaceID && id != deleteID {
						verb = "replaced by " + strconv.Quote(strings.TrimSpace(ruleText))
					}
					changes = append(changes, fmt.Sprintf("project rule #%d %q %s", id, r.RuleText, verb))
				}
			}
			if !found {
				return false, fmt.Errorf("rule #%d not found", id)
			}
		}
		if err := requireHumanForLoosening("`sen intake --delete/--replace`", changes); err != nil {
			return false, err
		}
	}
	// Đã qua cổng người (nếu cần): giờ mới thực sự xóa, thay hoặc thêm rule trong sổ cái và báo lại mã rule.
	if deleteID > 0 {
		if err := st.DeleteRule(deleteID); err != nil {
			return false, err
		}
		fmt.Fprintf(stdout, "Deleted rule #%d\n", deleteID)
		did = true
	}
	if strings.TrimSpace(ruleText) != "" {
		if replaceID > 0 {
			if err := st.ReplaceRule(replaceID, ruleText, quote, glob); err != nil {
				return false, err
			}
			fmt.Fprintf(stdout, "Replaced rule #%d\n", replaceID)
		} else {
			r, err := st.AddRule(ruleText, quote, glob)
			if err != nil {
				return false, err
			}
			fmt.Fprintf(stdout, "Added rule #%d [%s]\n", r.ID, r.PathGlob)
		}
		did = true
	}
	return did, nil
}

// applyReqIntake lưu yêu cầu chức năng cùng các neo kiểm chứng bảo mật (R_sec) và pháp lý Việt Nam (R_law).
func applyReqIntake(st *storage.Store, root, req, quote string, bugfix, sec, vnLaw bool, stdout io.Writer) (bool, error) {
	if strings.TrimSpace(req) == "" && !sec && !vnLaw {
		return false, nil
	}
	if quote == "" {
		quote = strings.TrimSpace(req)
		if quote == "" {
			quote = "companion-compliance-anchor"
		}
	}
	if strings.TrimSpace(req) != "" {
		r, err := st.AddRequirement("", quote, req, bugfix)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(stdout, "Recorded %s: %s\n", r.ID, r.Summary)
	}
	if sec {
		r, err := st.AddRequirement("R_sec", quote, "Security audit & secret/input boundary verification", false)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(stdout, "Recorded %s: %s\n", r.ID, r.Summary)
	}
	if vnLaw {
		r, err := st.AddRequirement("R_law", quote, "Vietnam legal compliance (PDPL / Decree 356 / AI label) verification", false)
		if err != nil {
			return false, err
		}
		fmt.Fprintf(stdout, "Recorded %s: %s\n", r.ID, r.Summary)
	}
	baseSnaps, _ := st.GetSnapshots(workspace.BaselineTaskID)
	if len(baseSnaps) == 0 {
		if err := workspace.CaptureBaseline(st, root); err != nil {
			return false, err
		}
	}
	return true, nil
}
