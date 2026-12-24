// Tệp agy_cmd_guard.go thực thi bộ lọc bảo mật cho lệnh run_command (chặn đụng .sen, biến môi trường nội bộ và tự phê duyệt SSDS).
package bridge

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// reDotSenRef phát hiện tham chiếu trực tiếp tới thư mục sổ cái nội bộ .sen.
	reDotSenRef = regexp.MustCompile(`(?i)(^|[\s"'/\\=])\.sen($|[\s"'/\\])`)
	// reSenProtectedFiles phát hiện thao tác trực tiếp lên tệp cơ sở dữ liệu, chữ ký cấu hình, cờ đóng pha, cờ xóa/sửa test hoặc bản sao lưu nâng cấp SSDS.
	reSenProtectedFiles = regexp.MustCompile(`(?i)(^|[\s"'/\\=])(state\.db|config\.sha256|config\.hmac|ledger\.hmac|\.secret_key|quarantine_reset_|closure_pending|\.allow_delete|\.allow_edit_tests|\.asked_approvals|ssds_upgrade_backup(?:\.json)?)($|[\s"'/\\])`)
	// reSqliteAgainstSen phát hiện công cụ sqlite3 nhắm vào cơ sở dữ liệu nội bộ của Sen.
	reSqliteAgainstSen = regexp.MustCompile(`(?i)\bsqlite3(?:\.exe)?\b[^\r\n]*\b(state\.db|ssds_|governance|evidence)\b`)
	// reObfuscatedDotSen phát hiện hành vi nối chuỗi, globbing hoặc mã hóa PowerShell (-e/-ec/-en/-enc/-encodedcommand) nhắm tới .sen.
	reObfuscatedDotSen = regexp.MustCompile(`(?i)(['"]\s*\.\s*['"]\s*\+\s*['"]\s*sen['"]|['"]\s*\.s\s*['"]\s*\+\s*['"]\s*en['"]|\.s[\*\?]n|\.\*en|\[\.\]sen|\s+-(?:e|ec|en|enc|encodedcommand)\s+)`)
	// reShellSourceWrite phát hiện hành vi ghi mã nguồn/manifest qua shell redirection, PowerShell cmdlet hoặc script inline.
	reShellSourceWrite = regexp.MustCompile(`(?i)(?:>>?|set-content|out-file|add-content|\btee\b|writealltext|writeallbytes|\bcurl\b[^\r\n]*\s-o\s|\bgit\s+apply\b|\bsed\s+-i\b)\s*[^\r\n]*(?:\.(?:go|py|ts|tsx|js|jsx|rs|java|cs|cpp|c|sql|json|toml|yaml|yml)\b|\b(?:dockerfile|makefile)\b)`)
	// reSenKeyDir phát hiện truy cập thư mục khóa HMAC dự án ngoài workspace (khóa ký .sen/config.hmac và .sen/decisions.json).
	reSenKeyDir = regexp.MustCompile(`(?i)sen-vn["'\x60^]*[\\/]+["'\x60^]*keys`)
	// reProtectedEnvVar phát hiện hành vi ghi đè biến môi trường nạp Rulepack hoặc nguồn tải gói của Sen.
	reProtectedEnvVar = regexp.MustCompile(`(?i)\b(SEN_SSDS_EXTRA_VERSIONS_DIR|SEN_PACKAGE_URL_OVERRIDES|SEN_UPDATE_API_URL|SEN_RELEASE_REPO|SEN_GITHUB_REPO|SEN_AUTONOMY|SEN_HARNESS|SEN_MISSION)\b`)
	// reHarnessDirAssign phát hiện GÁN thư mục cấu hình Harness (CLAUDE_CONFIG_DIR/CODEX_HOME) để khởi chạy agent không có hook Sen; chỉ đọc giá trị thì cho phép.
	reHarnessDirAssign = regexp.MustCompile(`(?i)((CLAUDE_CONFIG_DIR|CODEX_HOME)["'\]]*\s*=[^=]|\b(setx|set-item|new-item|setenvironmentvariable|putenv|setdefault)\b[^\r\n]*(CLAUDE_CONFIG_DIR|CODEX_HOME))`)
	// reHarnessBinary nhận diện lời gọi CLI agent Claude Code/Codex (kể cả đường dẫn, .exe/.cmd, npx).
	reHarnessBinary = regexp.MustCompile(`(?i)(^|[\s;&|("'/\\]|npx\s+)(claude|codex|@anthropic-ai/claude-code|@openai/codex)(\.exe|\.cmd|\.ps1)?($|[\s"'])`)
	// reHookFreeHarnessFlag nhận diện cờ khởi chạy agent lồng nhau không có hook Sen hoặc bỏ qua quyền (settings thay thế, bypass, tắt hook qua -c).
	reHookFreeHarnessFlag = regexp.MustCompile(`(?i)(--settings\b|--setting-sources\b|--dangerously-skip-permissions|--allow-dangerously-skip-permissions|bypasspermissions|--dangerously-bypass|disableallhooks|codex_hooks|(^|\s)(-c|--config)(\s+|=)\S*hook)`)
)

// commandLaunchesHookFreeHarness chặn agent tự khởi chạy một agent Claude/Codex lồng nhau với cấu hình thay thế/bỏ qua quyền/tắt hook (agent con sẽ không có hook Sen).
func commandLaunchesHookFreeHarness(cmdLine string) string {
	unescaped := shellEscapeStripper.Replace(cmdLine)
	if !reHarnessBinary.MatchString(unescaped) || !reHookFreeHarnessFlag.MatchString(unescaped) {
		return ""
	}
	return "Nested harness guard: launching Claude Code/Codex with alternate settings, permission bypass, or hooks disabled is blocked (the nested agent would run without Sen hooks). Ask the human to start it."
}

// commandTouchesDotSen kiểm tra câu lệnh shell có truy cập trái phép vào .sen, state.db, config.sha256 hoặc sqlite3 hay không (kể cả khi ngụy trang bằng backtick/caret).
func commandTouchesDotSen(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return false
	}
	if commandTouchesSenKeyDir(trimmed) {
		return true
	}
	unescaped := shellEscapeStripper.Replace(trimmed)
	for _, s := range []string{trimmed, unescaped} {
		if reDotSenRef.MatchString(s) ||
			reSenProtectedFiles.MatchString(s) ||
			reSqliteAgainstSen.MatchString(s) ||
			reObfuscatedDotSen.MatchString(s) {
			return true
		}
	}
	return false
}

// commandWritesSourceInPreCodePhase chặn ghi tệp mã nguồn qua shell trong các pha chuẩn bị P0..P3.
func commandWritesSourceInPreCodePhase(cmdLine string) string {
	if reShellSourceWrite.MatchString(cmdLine) {
		return "SSDS pre-code firewall: writing source/manifest files via shell redirection is forbidden during phases P0..P3."
	}
	return ""
}

// commandOverridesProtectedEnv chặn Agent tự ý gán biến môi trường nội bộ để giả mạo Rulepack SSDS hoặc nguồn cài đặt gói.
func commandOverridesProtectedEnv(cmdLine string) string {
	m := reProtectedEnvVar.FindString(cmdLine)
	if m == "" {
		if loc := reHarnessDirAssign.FindStringSubmatch(cmdLine); loc != nil {
			return "Harness config directory override (CLAUDE_CONFIG_DIR/CODEX_HOME) cannot be set via agent shell commands: the agent would run without Sen hooks."
		}
		return ""
	}
	return "Protected Sen environment variable " + m + " cannot be set or overridden via agent shell commands."
}

// shellEscapeStripper loại bỏ ký tự thoát đặc thù của PowerShell (`) và cmd.exe (^) khi phân tích tên lệnh/cờ.
var shellEscapeStripper = strings.NewReplacer("`", "", "^", "")

// commandRequiresHumanGovernanceConfirmation buộc IDE hỏi xác nhận người dùng thật (force_ask) khi lệnh cố tự phê duyệt hoặc bật --express.
func commandRequiresHumanGovernanceConfirmation(cmdLine string) (bool, string) {
	return commandRequiresHumanGovernanceConfirmationDepth(cmdLine, 0)
}

// commandRequiresHumanGovernanceConfirmationDepth đệ quy tối đa 6 tầng để bắt cả lệnh bọc qua powershell -c, cmd /c, sh -c, go run.
func commandRequiresHumanGovernanceConfirmationDepth(cmdLine string, depth int) (bool, string) {
	if depth > 6 {
		return false, ""
	}
	// Tách lệnh phức hợp thành từng đoạn độc lập và đệ quy kiểm tra cả câu lệnh bọc trong chuỗi đối số (powershell -c, sh -c, go run); giữ lý do NẶNG NHẤT trên mọi đoạn để cờ thường ở đoạn đầu không che lệnh chỉ-dành-cho-người ở đoạn sau.
	best, bestRank := "", 0
	consider := func(reason string) {
		if reason == "" {
			return
		}
		if r := gateReasonRank(reason); r > bestRank {
			best, bestRank = reason, r
		}
	}
	// Lệnh mở sen trong console mới/ẩn/giả (Start-Process -WindowStyle Hidden, start, conhost, winpty, CREATE_NEW_CONSOLE) là đường vòng qua cổng console nên chỉ người được chạy.
	consider(consoleLaunchGateReason(cmdLine))
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := expandArgumentArrays(tokenizeShellSegment(seg))
		for i, tok := range tokens {
			if strings.ContainsAny(tok, " \t\r\n;|&") {
				if hit, reason := commandRequiresHumanGovernanceConfirmationDepth(tok, depth+1); hit {
					consider(reason)
				}
			}
			isGoRunSen := i > 0 && strings.EqualFold(normalizeShellToken(tokens[i-1]), "run") && isCmdSenPackageToken(tok)
			if !isSenBinaryToken(tok) && !isGoRunSen {
				continue
			}
			// Quét toàn bộ cờ quản trị boolean và cờ tắt chuẩn (--seo off, --comments off, --mode personal) để buộc force_ask.
			consider(SenArgsGateReason(tokens[i+1:]))
		}
	}
	return best != "", best
}

// senHookInvocationReason là lý do deny khi agent tự gọi chế độ hook của sen (review P1/P2, B1): chỉ harness được gọi hook; một
// payload UserPromptSubmit giả pipe vào `sen brief --hook` từng bật được express mà không cần TTY hay mã.
const senHookInvocationReason = "Sen Hook Invocation Guard: AI agents must not run `sen ... --hook` themselves (only the IDE harness calls Sen hooks). Piping a hook payload into sen is blocked; ask the user to type the prompt or run the command in a terminal."

// shellWrapperBinaries là các lệnh nhận một chuỗi lệnh khác làm đối số (chuỗi đó được quét đệ quy).
var shellWrapperBinaries = map[string]bool{
	"powershell": true, "pwsh": true, "cmd": true, "sh": true, "bash": true, "zsh": true, "dash": true, "wsl": true,
	"invoke-expression": true, "iex": true, "start-process": true, "saps": true, "start": true, "env": true, "xargs": true,
}

// isSenHookFlagToken báo token là cờ chế độ hook của sen (`--hook`, `-hook`, `--hook=X`, `-hook=X`, kể cả khi chèn ` hoặc ^).
func isSenHookFlagToken(raw string) bool {
	return matchesBoolFlag(normalizeShellToken(raw), "hook")
}

// commandInvokesSenHook trả về lý do deny khi dòng lệnh gọi sen (tên tệp, đường dẫn, `go run ./cmd/sen`) kèm cờ `--hook` ở bất
// kỳ lệnh con nào, kể cả khi bọc qua powershell -c, cmd /c, sh -c, iex hay Start-Process. Chuỗi có khoảng trắng chỉ được quét
// đệ quy khi đứng sau một lệnh bọc shell, để thông điệp commit hay mẫu grep nhắc tới "sen brief --hook" không bị chặn nhầm.
func commandInvokesSenHook(cmdLine string) string {
	return commandInvokesSenHookDepth(cmdLine, 0)
}

// commandInvokesSenHookDepth là phần đệ quy (tối đa 6 tầng) của commandInvokesSenHook.
func commandInvokesSenHookDepth(cmdLine string, depth int) string {
	if depth > 6 {
		return ""
	}
	// Với mỗi lệnh con: đi vào đối số lồng của trình bọc shell (cmd /c, pwsh -c...), ghi vị trí binary sen rồi tìm cờ hook phía sau.
	for _, seg := range splitShellCommandSegments(shellEscapeStripper.Replace(cmdLine)) {
		tokens := expandArgumentArrays(tokenizeShellSegment(seg))
		sawWrapper, senAt := false, -1
		for i, tok := range tokens {
			if strings.ContainsAny(tok, " \t\r\n;|&") {
				if sawWrapper {
					if r := commandInvokesSenHookDepth(tok, depth+1); r != "" {
						return r
					}
				}
				continue
			}
			if shellWrapperBinaries[normalizeBinaryBaseName(tok)] {
				sawWrapper = true
			}
			if senAt < 0 && (isSenBinaryToken(tok) || (i > 0 && normalizeShellToken(tokens[i-1]) == "run" && isCmdSenPackageToken(tok))) {
				senAt = i
				continue
			}
			if senAt >= 0 && isSenHookFlagToken(tok) {
				return senHookInvocationReason
			}
		}
	}
	return ""
}

// consoleLaunchReason là lý do cổng chỉ-dành-cho-người khi agent mở sen trong console riêng (chứa "Autonomy Gate" nên được xếp hạng cao nhất).
const consoleLaunchReason = "Sen Autonomy Gate: Human confirmation required — AI agent cannot launch `sen` in a new, hidden, or pseudo console (Start-Process, start, conhost, winpty, CREATE_NEW_CONSOLE)."

// consoleLauncherBinaries là các lệnh mở tiến trình trong console/cửa sổ mới hoặc console giả.
var consoleLauncherBinaries = map[string]bool{
	"start-process": true, "saps": true, "start": true, "conhost": true, "winpty": true, "wt": true, "mintty": true, "openconsole": true,
}

// reConsoleSpawnMarker nhận diện API tạo console mới/ẩn/giả khi gọi qua mã nội tuyến (Python, Node, .NET, PowerShell).
var reConsoleSpawnMarker = regexp.MustCompile(`(?i)create_new_console|creationflags|detached_process|createpseudoconsole|pywinpty|winpty|node-pty|conpty|windowstyle|createnowindow|shellexecute|startupinfo`)

// consoleLaunchGateReason trả về lý do cổng nếu dòng lệnh vừa mở console riêng vừa gọi sen (kể cả sen nằm trong mảng đối số hoặc mã nội tuyến).
func consoleLaunchGateReason(cmdLine string) string {
	unescaped := shellEscapeStripper.Replace(cmdLine)
	sawSen := false
	// Bước 1: Trong từng đoạn lệnh, một lệnh mở console (Start-Process, start, conhost, winpty...) đứng trước lời gọi sen là đủ để cần người.
	for _, seg := range splitShellCommandSegments(unescaped) {
		tokens := expandArgumentArrays(tokenizeShellSegment(seg))
		launcherAt := -1
		for i, tok := range tokens {
			if launcherAt < 0 && consoleLauncherBinaries[normalizeBinaryBaseName(tok)] {
				launcherAt = i
			}
			goRunSen := i > 0 && normalizeShellToken(tokens[i-1]) == "run" && isCmdSenPackageToken(tok)
			if isSenBinaryToken(tok) || goRunSen || senInsideToken(tok) {
				sawSen = true
				if launcherAt >= 0 && launcherAt < i {
					return consoleLaunchReason
				}
			}
		}
	}
	// Bước 2: Mã nội tuyến (Python/Node/.NET) gọi sen kèm API tạo console mới/ẩn/giả ở bất kỳ đâu trong dòng lệnh.
	if sawSen && reConsoleSpawnMarker.MatchString(unescaped) {
		return consoleLaunchReason
	}
	return ""
}

// senInsideToken báo một token có khoảng trắng (chuỗi lệnh bọc trong -ArgumentList "..." hay -c "...") có chứa tên tệp thực thi sen.
func senInsideToken(tok string) bool {
	if !strings.ContainsAny(tok, " \t") {
		return false
	}
	subs := expandArgumentArrays(tokenizeShellSegment(tok))
	for j, sub := range subs {
		if isSenBinaryToken(sub) || (j > 0 && normalizeShellToken(subs[j-1]) == "run" && isCmdSenPackageToken(sub)) {
			return true
		}
	}
	return false
}

// expandArgumentArrays tách token không có khoảng trắng theo dấu phẩy và ngoặc (mảng đối số PowerShell `a,b`, danh sách Python `['sen','x']`) để mỗi phần tử được quét như một đối số.
func expandArgumentArrays(tokens []string) []string {
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		// Token có khoảng trắng là chuỗi lệnh bọc (được quét đệ quy riêng), token không có dấu phân cách mảng thì giữ nguyên.
		if strings.ContainsAny(tok, " \t") || !strings.ContainsAny(tok, ",[](){}") {
			out = append(out, tok)
			continue
		}
		// Tách phần tử mảng và bỏ dấu nháy còn sót quanh từng phần tử.
		for _, part := range strings.FieldsFunc(tok, func(r rune) bool { return strings.ContainsRune(",[](){}", r) }) {
			if p := strings.Trim(part, `"'`); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// SenArgsGateReason trả về lý do cổng quản trị NẶNG NHẤT cho danh sách đối số đứng sau tên lệnh sen (argv thật hoặc token đã tách), rỗng nếu không cần người duyệt; dùng chung cho hook và cưỡng chế trong tiến trình. Cờ "thường" đặt trước không thể che cờ chỉ-dành-cho-người hay cờ quản trị phía sau.
func SenArgsGateReason(rest []string) string {
	best, bestRank := "", 0
	for _, reason := range SenArgsGateReasons(rest) {
		if r := gateReasonRank(reason); r > bestRank {
			best, bestRank = reason, r
		}
	}
	return best
}

// gateReasonRank xếp hạng lý do cổng: chỉ-dành-cho-người (3) > quản trị khác (2) > cờ thường được tự duyệt khi tự hành (1).
func gateReasonRank(reason string) int {
	switch {
	case IsHumanOnlyGateReason(reason):
		return 3
	case IsRoutineGateReason(reason):
		return 1
	default:
		return 2
	}
}

// senFreeTextFlags là các cờ nhận văn bản tự do: giá trị của chúng (vd `--quote mission --req run`) không phải lệnh con/cờ và được bỏ qua khi quét cổng.
var senFreeTextFlags = []string{"quote", "req", "notes", "goal", "reason", "summary", "title", "description", "desc", "message"}

// isFreeTextFlag báo token là cờ văn bản tự do dạng tách rời (`--notes x`); dạng `--notes=x` tự mang giá trị nên không cần bỏ token kế tiếp.
func isFreeTextFlag(clean string) bool {
	for _, f := range senFreeTextFlags {
		if clean == "--"+f || clean == "-"+f {
			return true
		}
	}
	return false
}

// SenArgsGateReasons liệt kê MỌI lý do cổng quản trị tìm thấy trong danh sách đối số sen (bỏ qua giá trị của cờ văn bản tự do).
func SenArgsGateReasons(rest []string) []string {
	var out []string
	sawSDLC := false
	sawReview := false
	sawVersion := false
	sawMission := false
	sawUninstall := false
	sawArchive := false
	sawIntake := false
	skipNext := false
	for j, arg := range rest {
		clean := normalizeShellToken(arg)
		// Bước 1: Bỏ qua giá trị văn bản tự do (Go flag gán token kế tiếp làm giá trị chuỗi, kể cả khi nó trông như cờ).
		if skipNext {
			skipNext = false
			continue
		}
		if isFreeTextFlag(clean) {
			skipNext = true
			continue
		}
		// Bước 2: Khởi chạy mission, gỡ hook/xóa sổ cái (C1) và cấu hình/lập lịch archive cloud (M1) là quyền riêng của người dùng.
		if clean == "mission" {
			sawMission = true
			continue
		}
		if sawMission && (clean == "start" || clean == "run") {
			out = append(out, "Sen Mission Gate: Human confirmation required — AI agent cannot launch or resume `sen mission "+clean+"` (headless agents, detached runner).")
		}
		if clean == "uninstall" {
			sawUninstall = true
			continue
		}
		if sawUninstall && (matchesBoolFlag(clean, "confirm") || matchesBoolFlag(clean, "purge-ledger") || matchesBoolFlag(clean, "global")) {
			out = append(out, "Sen Uninstall Gate: Human confirmation required — AI agent cannot uninstall hooks or purge ledger via `sen uninstall`.")
		}
		if clean == "archive" {
			sawArchive = true
			continue
		}
		// Xóa hoặc thay rule dự án (guardrail người đặt) qua `sen intake --delete/--replace` cần người duyệt (review P1/P2, B2).
		if clean == "intake" {
			sawIntake = true
			continue
		}
		if sawIntake && (matchesBoolFlag(clean, "delete") || matchesBoolFlag(clean, "replace")) {
			out = append(out, "Sen Rule Gate: Human confirmation required before deleting or replacing a project rule via `sen intake --delete/--replace`.")
		}
		if sawArchive && (clean == "config" || clean == "schedule") {
			out = append(out, "Sen Archive Gate: Human confirmation required — AI agent cannot modify archive cloud config or OS scheduler via `sen archive "+clean+"`.")
		}
		// Bước 3: Cờ boolean quản trị và cờ tắt chuẩn có giá trị.
		if reason := boolFlagGateReason(clean); reason != "" {
			out = append(out, reason)
		}
		if val, ok := extractFlagValue(clean, rest, j, "seo"); ok && val == "off" {
			out = append(out, "SEN-STD-SEO-001 Gate: Human confirmation required before disabling Web SEO checks via `--seo off`.")
		}
		if val, ok := extractFlagValue(clean, rest, j, "comments"); ok && val == "off" {
			out = append(out, "SEN-STD-CODE-001 Gate: Human confirmation required before disabling Code Comment checks via `--comments off`.")
		}
		if val, ok := extractFlagValue(clean, rest, j, "web-guard"); ok && val == "off" {
			out = append(out, "SEC-WEB-GUARD-01 Gate: Human confirmation required before disabling Web Source Guard via `--web-guard off`.")
		}
		if val, ok := extractFlagValue(clean, rest, j, "mode"); ok && val == "personal" {
			out = append(out, "SSDS Governance Mode Gate: Human confirmation required before switching project governance to `--mode personal`.")
		}
		if val, ok := extractFlagValue(clean, rest, j, "install-toolchain"); ok && val != "list" {
			out = append(out, "Toolchain Provisioning Gate: Human confirmation required before downloading external toolchains via `--install-toolchain`.")
		}
		// Bước 4: Các lệnh con quản trị của `sen sdlc` (approve, exception, impact, review HUMAN_APPROVAL, version --rollback).
		if clean == "sdlc" {
			sawSDLC = true
			continue
		}
		if sawSDLC && (clean == "approve" || clean == "exception" || clean == "impact") {
			out = append(out, "SSDS §17/§21/§27 Governance Gate: Human confirmation required for `sen sdlc "+clean+"`.")
		}
		if sawSDLC && clean == "review" {
			sawReview = true
			continue
		}
		if sawReview && (clean == "human_approval" || strings.HasSuffix(clean, "=human_approval")) {
			out = append(out, "SSDS §21 Governance Gate: Human confirmation required for `sen sdlc review --mode HUMAN_APPROVAL`.")
		}
		if sawSDLC && clean == "version" {
			sawVersion = true
			continue
		}
		if sawVersion && matchesBoolFlag(clean, "rollback") {
			out = append(out, "SSDS Part II Governance Gate: Human confirmation required for `sen sdlc version --rollback`.")
		}
	}
	return out
}

// boolFlagGates liệt kê cờ boolean quản trị (theo thứ tự ưu tiên) cùng lý do buộc người dùng xác nhận.
var boolFlagGates = []struct{ flags, reason string }{
	{"approve", "SSDS §21 Governance Gate: Human confirmation required — AI agent cannot self-execute `--approve`."},
	{"express", "Autonomous Mode Gate: Human confirmation required before enabling `--express`."},
	{"sync-baseline", "Workspace Integrity Gate: Human confirmation required before resetting `__BASELINE__` via `--sync-baseline`."},
	{"rekey-hmac", "Security Gate: Human confirmation required before re-signing `.sen/config.hmac` via `--rekey-hmac`."},
	{"set-timeout", "Verification Timeout Gate: Human confirmation required before changing the signed verification timeout via `--set-timeout`."},
	{"skip-seo", "SEN-STD-SEO-001 Gate: Human confirmation required before bypassing Web SEO checks via `--skip-seo`."},
	{"skip-comments", "SEN-STD-CODE-001 Gate: Human confirmation required before bypassing Code Comment checks via `--skip-comments`."},
	{"skip-security", "SEN-STD-SEC-001 Gate: Human confirmation required before bypassing Security & Adversarial checks via `--skip-security`."},
	{"approve-auto-push-main allow-main", "SEN-STD-CI-001 Trust-Once Gate: Human confirmation required before granting main/master auto-push permission."},
	{"allow-delete", "Destructive Edit Gate: Human confirmation required before enabling file deletion via `--allow-delete`."},
	{"allow-edit-tests", "Test Integrity Gate: Human confirmation required before unlocking pre-existing test files via `--allow-edit-tests`."},
	// Chặn tự ý bỏ qua vệ sinh kho mã hoặc tự động kéo mã bên thứ ba từ thượng nguồn mà chưa có lệnh người dùng.
	{"clean-repo", "SEN-STD-CI-001 Hygiene Gate: Human confirmation required before untracking junk files and updating `.gitignore` via `--clean-repo`."},
	{"skip-hygiene", "SEN-STD-CI-001 Hygiene Gate: Human confirmation required before bypassing repository hygiene checks via `--skip-hygiene`."},
	// Lệnh điều khiển tự hành dành riêng cho người: duyệt/từ chối hàng chờ quyết định và bật/tắt chế độ tự hành.
	{"decide", "Sen Autonomy Gate: Human confirmation required — AI agent cannot approve or reject deferred decisions via `--decide`."},
	{"autonomy", "Sen Autonomy Gate: Human confirmation required before toggling unattended autonomy via `--autonomy`."},
	{"repair-config", "Sen Autonomy Gate: Human confirmation required — `--repair-config` re-signs .sen/config.json (autonomy off) and archives the tamper log; only the human may run it."},
	{"accept-hooks", "Sen Autonomy Gate: Human confirmation required — `--accept-hooks` signs non-Sen PreToolUse/PermissionRequest hooks so they are no longer reported as tamper; only the human may review and accept them."},
	{"sync-upstream", "Supply-Chain Security Gate: Human confirmation required before pulling and syncing upstream companion/reference repositories via `--sync-upstream`."},
}

// boolFlagGateReason trả về lý do cổng nếu đối số đã chuẩn hóa là một cờ boolean quản trị.
func boolFlagGateReason(clean string) string {
	for _, g := range boolFlagGates {
		for _, f := range strings.Fields(g.flags) {
			if matchesBoolFlag(clean, f) {
				return g.reason
			}
		}
	}
	return ""
}

// commandIsPushOrDeploy nhận diện các lệnh đẩy mã nguồn hoặc triển khai trực tiếp (git push, docker push, vercel, fly, wrangler, railway, kubectl, npm publish...) để khóa cổng security-audit.
func commandIsPushOrDeploy(cmdLine string) (bool, string) {
	return commandIsPushOrDeployDepth(cmdLine, 0)
}

// commandIsPushOrDeployDepth đệ quy tối đa 6 tầng để phát hiện lệnh push/deploy kể cả khi bọc trong powershell -c, cmd /c, sh -c hoặc $(...).
func commandIsPushOrDeployDepth(cmdLine string, depth int) (bool, string) {
	if depth > 6 {
		return false, ""
	}
	// Bước 1: Quét các khối thay thế lệnh $(...) và backtick trước khi tách đoạn shell.
	for _, subCmd := range extractCommandSubstitutions(cmdLine) {
		if hit, label := commandIsPushOrDeployDepth(subCmd, depth+1); hit {
			return true, label
		}
	}
	// Bước 2: Tách lệnh phức hợp thành từng đoạn độc lập và đệ quy kiểm tra cả câu lệnh bọc trong chuỗi đối số.
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := tokenizeShellSegment(seg)
		for i, tok := range tokens {
			if strings.ContainsAny(tok, " \t\r\n;|&") {
				if hit, label := commandIsPushOrDeployDepth(tok, depth+1); hit {
					return true, label
				}
			}
			bin := normalizeBinaryBaseName(tok)
			if bin == "" || isSenBinaryToken(tok) {
				continue
			}
			rest := tokens[i+1:]
			if hit, label := matchPushOrDeploySubcommand(bin, rest); hit {
				return true, label
			}
		}
	}
	return false, ""
}

// extractCommandSubstitutions trích xuất nội dung bên trong biểu thức thay thế lệnh $(...) hoặc `...` để ngăn lách qua subshell.
func extractCommandSubstitutions(cmdLine string) []string {
	var out []string
	// Trích xuất từng cặp $(...) có hỗ trợ ngoặc lồng nhau.
	for i := 0; i < len(cmdLine)-1; i++ {
		if cmdLine[i] == '$' && cmdLine[i+1] == '(' {
			depth := 1
			j := i + 2
			for ; j < len(cmdLine) && depth > 0; j++ {
				if cmdLine[j] == '(' {
					depth++
				} else if cmdLine[j] == ')' {
					depth--
				}
			}
			if depth == 0 {
				if inner := strings.TrimSpace(cmdLine[i+2 : j-1]); inner != "" {
					out = append(out, inner)
				}
				i = j - 1
			}
		}
	}
	return out
}

// normalizeBinaryBaseName chuẩn hóa tên tệp thực thi không kèm đường dẫn, tiền tố subshell, ký tự thoát bash (g\it) hay hậu tố .exe/.cmd/.bat/.ps1.
func normalizeBinaryBaseName(raw string) string {
	cleaned := shellEscapeStripper.Replace(strings.Trim(strings.TrimSpace(raw), `"'()&$!`))
	cleaned = strings.TrimLeft(cleaned, "$(")
	if cleaned == "" || strings.HasPrefix(cleaned, "-") {
		return ""
	}
	// Xử lý kỹ thuật thoát ký tự trong bash/sh như `g\it` khi không phải đường dẫn Windows (C:\..., .\..., \...).
	if strings.Contains(cleaned, `\`) && !strings.Contains(cleaned, ":") &&
		!strings.HasPrefix(cleaned, `\`) && !strings.HasPrefix(cleaned, ".") && !strings.Contains(cleaned, "/") {
		cleaned = strings.ReplaceAll(cleaned, `\`, "")
	}
	norm := strings.ReplaceAll(cleaned, `\`, `/`)
	base := strings.ToLower(filepath.Base(norm))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		base = strings.TrimSuffix(base, ext)
	}
	return base
}

// isGlobalValueFlag xác định các cờ toàn cục đứng trước lệnh con mà nhận một đối số giá trị ngay phía sau.
func isGlobalValueFlag(bin, flag string) bool {
	switch bin {
	case "git":
		return flag == "-c" || flag == "--git-dir" || flag == "--work-tree" || flag == "--namespace" || flag == "--config-env"
	case "kubectl":
		return flag == "-n" || flag == "--namespace" || flag == "--context" || flag == "--kubeconfig" || flag == "--cluster" || flag == "--user"
	case "helm":
		return flag == "-n" || flag == "--namespace" || flag == "--kube-context" || flag == "--kubeconfig"
	case "docker", "podman":
		return flag == "-h" || flag == "--host" || flag == "-c" || flag == "--context" || flag == "--config"
	case "gh":
		return flag == "-r" || flag == "--repo"
	}
	return false
}

// isEffectiveDryRun chỉ công nhận cờ chạy thử (--dry-run hoặc -n của git) trên công cụ hỗ trợ thực sự, đứng sau lệnh con, trước `--`, không bị ghép làm giá trị cờ khác và không bị `--no-dry-run` phủ định.
func isEffectiveDryRun(bin string, rest []string, subIdx int) bool {
	switch bin {
	case "git", "npm", "pnpm", "yarn", "cargo", "helm", "kubectl", "wrangler":
	default:
		return false
	}
	if subIdx < 0 || subIdx+1 >= len(rest) {
		return false
	}
	valueTakingSubFlags := map[string]bool{
		"-o": true, "--push-option": true, "-m": true, "--message": true,
		"-f": true, "--file": true, "--notes": true, "--repo": true, "-r": true,
		"--tag": true, "--title": true, "--target": true, "--context": true,
		"--namespace": true, "--kubeconfig": true, "--env": true, "-e": true,
	}
	dryRun := false
	// Duyệt tuần tự đối số sau lệnh con, bỏ qua giá trị đi kèm của cờ nhận tham số và dừng tại `--`.
	for j := subIdx + 1; j < len(rest); j++ {
		c := normalizeShellToken(rest[j])
		if c == "--" {
			break
		}
		if valueTakingSubFlags[c] || (bin != "git" && c == "-n") {
			j++
			continue
		}
		if c == "--dry-run" || (bin == "git" && c == "-n") {
			dryRun = true
		} else if c == "--no-dry-run" {
			dryRun = false
		}
	}
	return dryRun
}

// matchPushOrDeploySubcommand đối chiếu tên công cụ và đối số kế tiếp để phát hiện thao tác push/release/deploy thực tế.
func matchPushOrDeploySubcommand(bin string, rest []string) (bool, string) {
	// Bước 1: Bỏ qua cờ cấu hình toàn cục đứng trước lệnh con (ví dụ: git -C path push, kubectl -n prod apply).
	subIdx := -1
	for j := 0; j < len(rest); j++ {
		c := normalizeShellToken(rest[j])
		if c == "" {
			continue
		}
		if strings.HasPrefix(c, "-") {
			if isGlobalValueFlag(bin, c) {
				j++
			}
			continue
		}
		subIdx = j
		break
	}
	sub := ""
	if subIdx >= 0 {
		sub = normalizeShellToken(rest[subIdx])
	}
	// Bước 2: Xác minh cờ --dry-run hợp lệ và nhận diện cờ --prod/--production cho các CLI triển khai.
	if isEffectiveDryRun(bin, rest, subIdx) {
		return false, ""
	}
	hasProdFlag := false
	for _, a := range rest {
		c := normalizeShellToken(a)
		if c == "--prod" || c == "--production" {
			hasProdFlag = true
		}
	}
	// Bước 3: Đối chiếu tên công cụ với danh sách lệnh con đẩy mã nguồn, đóng gói phát hành hoặc triển khai lên môi trường chạy.
	switch bin {
	case "git":
		if sub == "push" {
			return true, "git push"
		}
	case "docker", "podman":
		if sub == "push" {
			return true, bin + " push"
		}
	case "gh":
		// Bỏ qua các cờ như -R/--repo đứng giữa `gh release` và lệnh con `create`.
		if sub == "release" && subIdx >= 0 {
			for k := subIdx + 1; k < len(rest); k++ {
				t := normalizeShellToken(rest[k])
				if strings.HasPrefix(t, "-") {
					if t == "-r" || t == "--repo" {
						k++
					}
					continue
				}
				if t == "create" {
					return true, "gh release create"
				}
				break
			}
		}
	case "vercel":
		if sub == "deploy" || hasProdFlag {
			return true, "vercel deploy"
		}
	case "netlify":
		if sub == "deploy" {
			return true, "netlify deploy"
		}
	case "fly", "flyctl":
		if sub == "deploy" {
			return true, bin + " deploy"
		}
	case "wrangler":
		if sub == "deploy" || sub == "publish" {
			return true, "wrangler " + sub
		}
	case "railway":
		if sub == "up" || sub == "deploy" {
			return true, "railway " + sub
		}
	case "firebase":
		if sub == "deploy" {
			return true, "firebase deploy"
		}
	case "kubectl":
		if sub == "apply" {
			return true, "kubectl apply"
		}
	case "helm":
		if sub == "upgrade" || sub == "install" {
			return true, "helm " + sub
		}
	case "terraform":
		if sub == "apply" {
			return true, "terraform apply"
		}
	case "npm", "pnpm", "yarn", "cargo":
		if sub == "publish" {
			return true, bin + " publish"
		}
	case "twine":
		if sub == "upload" {
			return true, "twine upload"
		}
	}
	return false, ""
}

// extractCommandTargetDirs trích xuất các thư mục dự án con xuất hiện trong cd/Set-Location/Push-Location/git -C/--work-tree để chặn lách từ thư mục mẹ.
func extractCommandTargetDirs(cmdLine string) []string {
	var dirs []string
	seen := make(map[string]bool)
	add := func(raw string) {
		p := strings.Trim(strings.TrimSpace(raw), `"'`)
		if p == "" || strings.HasPrefix(p, "-") || seen[p] {
			return
		}
		seen[p] = true
		dirs = append(dirs, p)
	}
	// Quét từng đoạn lệnh độc lập để thu thập thư mục đích của cd, Set-Location, Push-Location và git -C/--work-tree.
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := tokenizeShellSegment(seg)
		for i, tok := range tokens {
			bin := normalizeBinaryBaseName(tok)
			if (bin == "cd" || bin == "set-location" || bin == "sl" || bin == "push-location" || bin == "pushd") && i+1 < len(tokens) {
				next := tokens[i+1]
				if strings.HasPrefix(next, "-") && i+2 < len(tokens) {
					add(tokens[i+2])
				} else {
					add(next)
				}
			}
			if bin == "git" {
				for j := i + 1; j < len(tokens); j++ {
					c := normalizeShellToken(tokens[j])
					if (c == "-c" || c == "--work-tree") && j+1 < len(tokens) {
						add(tokens[j+1])
						j++
					} else if strings.HasPrefix(c, "--work-tree=") {
						add(tokens[j][strings.IndexByte(tokens[j], '=')+1:])
					}
				}
			}
		}
	}
	return dirs
}

// matchesBoolFlag kiểm tra cả 4 dạng cờ boolean của Go flag (--name, -name, --name=..., -name=...) để chặn lách luật =true/=1.
func matchesBoolFlag(clean, name string) bool {
	return clean == "--"+name || clean == "-"+name ||
		strings.HasPrefix(clean, "--"+name+"=") || strings.HasPrefix(clean, "-"+name+"=")
}

// extractFlagValue trích xuất giá trị của cờ dạng `--name val`, `-name val`, `--name=val` hoặc `-name=val`.
func extractFlagValue(clean string, rest []string, j int, name string) (string, bool) {
	if clean == "--"+name || clean == "-"+name {
		if j+1 < len(rest) {
			return normalizeShellToken(rest[j+1]), true
		}
		return "", true
	}
	if strings.HasPrefix(clean, "--"+name+"=") || strings.HasPrefix(clean, "-"+name+"=") {
		return clean[strings.IndexByte(clean, '=')+1:], true
	}
	return "", false
}

// normalizeShellToken chuẩn hóa đối số dòng lệnh bằng cách cắt dấu nháy và gỡ ký tự thoát ngụy trang (` hoặc ^).
func normalizeShellToken(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), `"'`)
	return strings.ToLower(shellEscapeStripper.Replace(trimmed))
}

// isCmdSenPackageToken nhận diện đối số gói nguồn ./cmd/sen khi chạy qua `go run ./cmd/sen ...`.
func isCmdSenPackageToken(raw string) bool {
	norm := strings.ReplaceAll(normalizeShellToken(raw), `\`, `/`)
	return norm == "./cmd/sen" || norm == "cmd/sen" || strings.HasSuffix(norm, "/cmd/sen")
}

// isSenBinaryToken nhận diện tên tệp thực thi sen trên mọi hệ điều hành (sen, sen.exe, ./bin/sen, bin\sen.cmd, kể cả khi chèn ` hoặc ^).
func isSenBinaryToken(raw string) bool {
	cleaned := shellEscapeStripper.Replace(strings.Trim(strings.TrimSpace(raw), `"'()&`))
	if cleaned == "" || strings.HasPrefix(cleaned, "-") {
		return false
	}
	norm := strings.ReplaceAll(cleaned, `\`, `/`)
	base := strings.ToLower(filepath.Base(norm))
	switch base {
	case "sen", "sen.exe", "sen.cmd", "sen.bat", "sen.ps1":
		return true
	default:
		return false
	}
}

// splitShellCommandSegments tách chuỗi lệnh phức hợp theo các toán tử nối lệnh (;, |, &, xuống dòng) có tôn trọng dấu nháy.
func splitShellCommandSegments(cmdLine string) []string {
	var segs []string
	var cur strings.Builder
	var quote rune
	for _, r := range cmdLine {
		if quote != 0 {
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			cur.WriteRune(r)
			continue
		}
		if r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segs = append(segs, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		segs = append(segs, s)
	}
	return segs
}

// tokenizeShellSegment tách một đoạn lệnh đơn thành mảng đối số (giữ nguyên cụm nằm trong dấu nháy đơn hoặc nháy kép).
func tokenizeShellSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	for _, r := range seg {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
