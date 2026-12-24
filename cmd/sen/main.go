// Package main cung cấp điểm vào CLI của Sen-VN với đúng 9 lệnh cố định (Dual-Mode SSDS v1.1.0, SEO, Comment, Security Audit & Git/CI).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/verify"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// Config là bí danh thống nhất trỏ tới workspace.RuntimeConfig (nguồn sự thật duy nhất).
type Config = workspace.RuntimeConfig

// main khởi chạy CLI dựa trên thư mục làm việc hiện tại và trả mã thoát chuẩn cho hệ điều hành.
func main() {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "sen: getwd error: %v\n", err)
		os.Exit(1)
	}
	os.Exit(RunInDir(cwd, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// printUsage in bảng hướng dẫn sử dụng đúng 9 lệnh cốt lõi của Sen-VN theo phiên bản hiện hành.
func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Sen-VN v%s — Deterministic AI Coding, Dual-Mode SSDS & Multi-Standard Referee (9 Commands)

Usage:
  sen [--project <dir>] init [--workspace-layout] [--mode <auto|personal|enterprise>] [--seo <auto|on|off>] [--comments <auto|on|off>] [--lang <auto|vi|en>] [--with-companions] [--install-companions] [--packs <list|all|csv>] [--install-toolchain <list|auto|go,node,python,ffmpeg>] [--profile <auto|code|web|video|media|docs>] [--express] [--agy-hooks] [--update] [--sync-upstream]
  sen [--project <dir>] brief [--path <file>] [--hook [event]]
  sen [--project <dir>] intake --quote "<raw>" --req "<summary>" [--bugfix] [--security] [--vn-law] [--express]
  sen [--project <dir>] intake --rule "<text>" [--quote "<raw>"] [--glob "*"] [--replace <id>] [--delete <id>]
  sen [--project <dir>] begin <task_id> --reqs R1,R2 --files f1,f2 [--phase P5] [--components C1,C2] [--kind feature|bugfix|ui] [--allow-delete] [--allow-edit-tests] [--parallel] [--express] [--title "..."]
  sen [--project <dir>] verify <task_id> [--skip-seo] [--skip-comments] [--skip-security] -- <bin> [args...]
  sen [--project <dir>] undo [task_id]
  sen [--project <dir>] done [--skip-seo] [--skip-comments] [--skip-security] [--skip-hygiene] [--push] [--allow-main] [--watch-ci] [--commit-msg "..."] [--max-ci-rounds 3] [-- <suite_bin> <args...>]
  sen [--project <dir>] status [--approve] [--express] [--gc] [--sync-baseline] [--rekey-hmac] [--set-timeout <seconds>] [--approve-auto-push-main] [--revoke-auto-push-main] [--clean-repo] [--repair-config [--keep-current]] [--accept-hooks]
  sen [--project <dir>] sdlc <classify|status|gate|review|review-pack|review-submit|approve|impact|exception|sync|version> [flags]
  sen [--project <dir>] mission start --goal "..." [--spec plan.md] [--agents claude,codex] [--until 07:00|8h] [--detach] [--permission safe|bypass] [--max-items 20] [--agent-timeout 45m] [--no-branch]
  sen [--project <dir>] mission <run|status|report|stop|list> [mission_id]
  sen archive <sweep|now|list|config|schedule|restore> [flags]
  sen [--project <dir>] doctor
  sen [--project <dir>] uninstall [--global] [--purge-ledger] [--confirm]
  sen [--project <dir>] mcp
`, workspace.CurrentVersion)
}

// isHookBriefInvocation kiểm tra lệnh có phải `sen brief --hook ...` để bảo toàn luồng JSON thuần trên stdout.
func isHookBriefInvocation(cmd string, args []string) bool {
	if cmd != "brief" {
		return false
	}
	for _, a := range args {
		t := strings.TrimSpace(a)
		if t == "--hook" || t == "-hook" || strings.HasPrefix(t, "--hook=") || strings.HasPrefix(t, "-hook=") {
			return true
		}
	}
	return false
}

// RunInDir điều phối và thực thi một trong 9 lệnh CLI cấp cao nhất của Sen-VN (hỗ trợ cờ --project cô lập đa dự án và in nhãn phiên bản).
func RunInDir(cwd string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Bước 1: Tách cờ --project và xác định tên lệnh con hợp lệ.
	effCwd, remArgs, flagErr := consumeLeadingProjectFlag(cwd, args)
	if flagErr != nil {
		fmt.Fprintf(stderr, "sen error: %v\n", flagErr)
		return 1
	}
	if len(remArgs) == 0 {
		printUsage(stderr)
		return 1
	}
	cmd := strings.TrimSpace(remArgs[0])
	rest := remArgs[1:]

	// Bước 2: In nhãn phiên bản [Sen-VN v<version>] cho mọi lệnh CLI thông thường (bỏ qua --hook JSON và mcp JSON-RPC để giữ luồng thuần).
	validCmd := cmd == "init" || cmd == "brief" || cmd == "intake" || cmd == "begin" ||
		cmd == "verify" || cmd == "undo" || cmd == "done" || cmd == "status" || cmd == "sdlc" || cmd == "mission" ||
		cmd == "archive" || cmd == "doctor" || cmd == "uninstall" || cmd == "mcp"
	if validCmd && !isHookBriefInvocation(cmd, rest) && cmd != "mcp" {
		fmt.Fprintf(stdout, "[Sen-VN v%s]\n", workspace.CurrentVersion)
	}

	// Bước 3: Cưỡng chế cổng người dùng ngay trong tiến trình (chống agent gọi sen gián tiếp lách hook) và kiểm tra hook Harness còn nguyên trước verify/done.
	gateConfirmedHuman = false
	defer func() { gateConfirmedHuman = false }()
	if validCmd {
		gateRoot := resolveProjectRoot(effCwd)
		if gateErr := enforceHumanGate(gateRoot, cmd, rest); gateErr != nil {
			fmt.Fprintf(stderr, "sen %s error: %v\n", cmd, gateErr)
			return 1
		}
		// Hạ tier SDLC của dự án đã có qua `sen sdlc classify --workflow` cũng là nới lỏng: chỉ người ở terminal (Kiểm R1, P1).
		if tierErr := requireHumanForLoosening("`sen sdlc classify --workflow`", workflowTierLoosening(gateRoot, cmd, rest)); tierErr != nil {
			fmt.Fprintf(stderr, "sen %s error: %v\n", cmd, tierErr)
			return 1
		}
		if cmd == "verify" || cmd == "done" {
			if wErr := bridge.HarnessWiringError(gateRoot); wErr != nil {
				fmt.Fprintf(stderr, "sen %s error: %v\n", cmd, wErr)
				return 1
			}
		}
	}

	// Bước 4: Định tuyến thực thi đúng lệnh con và báo lỗi chuẩn ra stderr nếu thất bại.
	var err error
	switch cmd {
	case "init":
		err = cmdInit(effCwd, rest, stdout)
	case "brief":
		err = cmdBrief(effCwd, rest, stdin, stdout)
	case "intake":
		err = cmdIntake(effCwd, rest, stdout)
	case "begin":
		err = cmdBegin(effCwd, rest, stdout)
	case "verify":
		err = cmdVerify(effCwd, rest, stdout)
	case "undo":
		err = cmdUndo(effCwd, rest, stdout)
	case "done":
		err = cmdDone(effCwd, rest, stdout)
	case "status":
		err = cmdStatus(effCwd, rest, stdout)
	case "sdlc":
		err = cmdSDLC(effCwd, rest, stdout)
	case "mission":
		err = cmdMission(effCwd, rest, stdout)
	case "archive":
		err = cmdArchive(effCwd, rest, stdout)
	case "doctor":
		err = cmdDoctor(effCwd, rest, stdout)
	case "uninstall":
		err = cmdUninstall(effCwd, rest, stdout)
	case "mcp":
		err = cmdMCP(effCwd, stdin, stdout)
	default:
		fmt.Fprintf(stderr, "sen: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 1
	}

	if err != nil {
		fmt.Fprintf(stderr, "sen %s error: %v\n", cmd, err)
		return 1
	}
	return 0
}

// consumeLeadingProjectFlag trích xuất cờ tùy chọn --project <dir> đứng trước tên lệnh con để chỉ định đúng dự án đích.
func consumeLeadingProjectFlag(cwd string, args []string) (string, []string, error) {
	effCwd := cwd
	for len(args) > 0 {
		tok := strings.TrimSpace(args[0])
		if tok == "--project" || tok == "-project" {
			if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
				return "", nil, fmt.Errorf("--project requires a non-empty directory path")
			}
			target := strings.TrimSpace(args[1])
			if !filepath.IsAbs(target) {
				target = filepath.Join(effCwd, target)
			}
			effCwd = filepath.Clean(target)
			args = args[2:]
			continue
		}
		if strings.HasPrefix(tok, "--project=") || strings.HasPrefix(tok, "-project=") {
			idx := strings.IndexByte(tok, '=')
			target := strings.TrimSpace(tok[idx+1:])
			if target == "" {
				return "", nil, fmt.Errorf("--project requires a non-empty directory path")
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(effCwd, target)
			}
			effCwd = filepath.Clean(target)
			args = args[1:]
			continue
		}
		break
	}
	return effCwd, args, nil
}

// resolveProjectRoot định vị ranh giới gốc của dự án gần nhất mà không để rò rỉ sang Workspace mẹ bên ngoài.
func resolveProjectRoot(cwd string) string {
	projRoot, _ := workspace.ResolveNearestProjectRoot("", cwd)
	if strings.TrimSpace(projRoot) != "" {
		return projRoot
	}
	return cwd
}

// openExistingStore mở sổ cái SQLite .sen/state.db hiện có, báo lỗi rõ ràng nếu chưa chạy sen init.
func openExistingStore(root string) (*storage.Store, error) {
	dbPath := filepath.Join(root, ".sen", "state.db")
	if !fileExists(dbPath) {
		return nil, fmt.Errorf("workspace not initialized (.sen/state.db missing); run `sen init` or `sen sdlc classify` first")
	}
	return storage.Open(dbPath)
}

// loadConfig đọc .sen/config.json và bắt buộc đối chiếu chữ ký SHA-256 + HMAC-SHA256 (chống hạ cấp HMAC).
func loadConfig(root string) (Config, error) {
	// Khởi tạo giá trị mặc định v1.4 rồi nạp cấu hình đã ký HMAC từ đĩa và điền bù các trường còn thiếu.
	resolvedDefault := workspace.ResolveDomainProfile(root, "auto")
	cfg := Config{
		Version:          "1.4",
		AllowedBinaries:  verify.DefaultAllowedBinaries(),
		ProjectVerifyCmd: detectDefaultVerifyCmd(root, resolvedDefault),
		TimeoutSeconds:   120,
		DomainProfile:    "auto",
	}
	loaded, exists, err := workspace.VerifySignedConfig(root)
	if err != nil {
		return cfg, err
	}
	if exists && loaded != nil {
		cfg = *loaded
		if len(cfg.ProjectVerifyCmd) == 0 {
			cfg.ProjectVerifyCmd = detectDefaultVerifyCmd(root, workspace.ResolveDomainProfile(root, cfg.DomainProfile))
		}
	}
	if len(cfg.AllowedBinaries) == 0 {
		cfg.AllowedBinaries = verify.DefaultAllowedBinaries()
	} else if !containsFold(cfg.AllowedBinaries, "node") {
		// Cấu hình ký từ bản cũ chưa có `node`; bổ sung vì verify chỉ cho phép `node --test` (cấm -e/--eval).
		cfg.AllowedBinaries = append(cfg.AllowedBinaries, "node")
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 120
	}
	if strings.TrimSpace(cfg.DomainProfile) == "" {
		cfg.DomainProfile = "auto"
	}
	return cfg, nil
}

// saveConfig ghi .sen/config.json kèm chữ ký .sen/config.sha256 và .sen/config.hmac dùng khóa OS-level.
func saveConfig(root string, cfg Config) error {
	return workspace.SaveSignedConfig(root, cfg)
}

// applyExpressFlagIfVisited cập nhật cờ express_mode vào .sen/config.json nếu người dùng truyền tường minh trên CLI; bật express
// (nới lỏng) chỉ người ở terminal mới làm được, tắt thì không cần xác nhận.
func applyExpressFlagIfVisited(root string, fs *flag.FlagSet, val bool) error {
	if !flagVisited(fs, "express") {
		return nil
	}
	cfg, err := loadConfig(root)
	if err != nil {
		return err
	}
	updated := cfg
	updated.ExpressMode = val
	if err := requireHumanForLoosening("`--express`", loosenedConfigFields(cfg, updated)); err != nil {
		return err
	}
	cfg.ExpressMode = val
	return saveConfig(root, cfg)
}

// flagVisited kiểm tra xem một cờ cụ thể có được truyền tường minh trong danh sách tham số CLI hay không.
func flagVisited(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// detectDefaultVerifyCmd tự động nhận diện lệnh kiểm thử mặc định theo ngôn ngữ và chuyên ngành của dự án.
func detectDefaultVerifyCmd(root, resolvedProfile string) []string {
	switch resolvedProfile {
	case "docs", "video", "media":
		return nil
	}
	switch {
	case fileExists(filepath.Join(root, "go.mod")):
		return []string{"go", "test", "-count=1", "-v", "./..."}
	case fileExists(filepath.Join(root, "package.json")):
		return []string{"npm", "test"}
	case fileExists(filepath.Join(root, "pyproject.toml")) || fileExists(filepath.Join(root, "pytest.ini")):
		return []string{"pytest"}
	default:
		return nil
	}
}

// containsFold kiểm tra danh sách có chứa phần tử bằng target (không phân biệt hoa thường).
func containsFold(items []string, target string) bool {
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), target) {
			return true
		}
	}
	return false
}

// fileExists kiểm tra đường dẫn tồn tại và là tệp thông thường (không phải thư mục).
func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// splitDoubleDash tách danh sách tham số CLI thành phần trước và phần sau dấu phân cách "--".
func splitDoubleDash(args []string) (before, after []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// reorderFlagsFirst đưa các cờ (--flag) lên trước đối số vị trí (dừng tại "--" và bảo toàn giá trị bắt đầu bằng dấu "-").
func reorderFlagsFirst(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			name := strings.TrimLeft(tok, "-")
			eqIdx := strings.IndexByte(name, '=')
			if eqIdx >= 0 {
				flags = append(flags, tok)
				continue
			}
			flags = append(flags, tok)
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, tok)
		}
	}
	return append(flags, pos...)
}
