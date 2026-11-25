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
	// reSenProtectedFiles phát hiện thao tác trực tiếp lên tệp cơ sở dữ liệu, chữ ký cấu hình, cờ đóng pha hoặc bản sao lưu nâng cấp SSDS.
	reSenProtectedFiles = regexp.MustCompile(`(?i)(^|[\s"'/\\=])(state\.db|config\.sha256|config\.hmac|ledger\.hmac|\.secret_key|quarantine_reset_|closure_pending|ssds_upgrade_backup(?:\.json)?)($|[\s"'/\\])`)
	// reSqliteAgainstSen phát hiện công cụ sqlite3 nhắm vào cơ sở dữ liệu nội bộ của Sen.
	reSqliteAgainstSen = regexp.MustCompile(`(?i)\bsqlite3(?:\.exe)?\b[^\r\n]*\b(state\.db|ssds_|governance|evidence)\b`)
	// reObfuscatedDotSen phát hiện hành vi nối chuỗi, globbing hoặc mã hóa PowerShell (-e/-ec/-en/-enc/-encodedcommand) nhắm tới .sen.
	reObfuscatedDotSen = regexp.MustCompile(`(?i)(['"]\s*\.\s*['"]\s*\+\s*['"]\s*sen['"]|['"]\s*\.s\s*['"]\s*\+\s*['"]\s*en['"]|\.s[\*\?]n|\.\*en|\[\.\]sen|\s+-(?:e|ec|en|enc|encodedcommand)\s+)`)
	// reShellSourceWrite phát hiện hành vi ghi mã nguồn/manifest qua shell redirection, PowerShell cmdlet hoặc script inline.
	reShellSourceWrite = regexp.MustCompile(`(?i)(?:>>?|set-content|out-file|add-content|\btee\b|writealltext|writeallbytes|\bcurl\b[^\r\n]*\s-o\s|\bgit\s+apply\b|\bsed\s+-i\b)\s*[^\r\n]*(?:\.(?:go|py|ts|tsx|js|jsx|rs|java|cs|cpp|c|sql|json|toml|yaml|yml)\b|\b(?:dockerfile|makefile)\b)`)
	// reProtectedEnvVar phát hiện hành vi ghi đè biến môi trường nạp Rulepack hoặc nguồn tải gói của Sen.
	reProtectedEnvVar = regexp.MustCompile(`(?i)\b(SEN_SSDS_EXTRA_VERSIONS_DIR|SEN_PACKAGE_URL_OVERRIDES|SEN_UPDATE_API_URL|SEN_GITHUB_REPO)\b`)
)

// commandTouchesDotSen kiểm tra câu lệnh shell có truy cập trái phép vào .sen, state.db, config.sha256 hoặc sqlite3 hay không.
func commandTouchesDotSen(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return false
	}
	return reDotSenRef.MatchString(trimmed) ||
		reSenProtectedFiles.MatchString(trimmed) ||
		reSqliteAgainstSen.MatchString(trimmed) ||
		reObfuscatedDotSen.MatchString(trimmed)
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
	// Tách chuỗi lệnh phức hợp và đệ quy kiểm tra các lệnh bọc lồng nhau (powershell -c, sh -c, go run).
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := tokenizeShellSegment(seg)
		for i, tok := range tokens {
			if strings.ContainsAny(tok, " \t\r\n;|&") {
				if hit, reason := commandRequiresHumanGovernanceConfirmationDepth(tok, depth+1); hit {
					return true, reason
				}
			}
			isGoRunSen := i > 0 && strings.EqualFold(normalizeShellToken(tokens[i-1]), "run") && isCmdSenPackageToken(tok)
			if !isSenBinaryToken(tok) && !isGoRunSen {
				continue
			}
			// Quét toàn bộ cờ quản trị boolean và cờ tắt chuẩn (--seo off, --comments off, --mode personal) để buộc force_ask.
			rest := tokens[i+1:]
			sawSDLC := false
			sawReview := false
			sawVersion := false
			for j, arg := range rest {
				clean := normalizeShellToken(arg)
				if matchesBoolFlag(clean, "approve") {
					return true, "SSDS §21 Governance Gate: Human confirmation required — AI agent cannot self-execute `--approve`."
				}
				if matchesBoolFlag(clean, "express") {
					return true, "Autonomous Mode Gate: Human confirmation required before enabling `--express`."
				}
				if matchesBoolFlag(clean, "sync-baseline") {
					return true, "Workspace Integrity Gate: Human confirmation required before resetting `__BASELINE__` via `--sync-baseline`."
				}
				if matchesBoolFlag(clean, "rekey-hmac") {
					return true, "Security Gate: Human confirmation required before re-signing `.sen/config.hmac` via `--rekey-hmac`."
				}
				if matchesBoolFlag(clean, "skip-seo") {
					return true, "SEN-STD-SEO-001 Gate: Human confirmation required before bypassing Web SEO checks via `--skip-seo`."
				}
				if matchesBoolFlag(clean, "skip-comments") {
					return true, "SEN-STD-CODE-001 Gate: Human confirmation required before bypassing Code Comment checks via `--skip-comments`."
				}
				if matchesBoolFlag(clean, "skip-security") {
					return true, "SEN-STD-SEC-001 Gate: Human confirmation required before bypassing Security & Adversarial checks via `--skip-security`."
				}
				if matchesBoolFlag(clean, "approve-auto-push-main") || matchesBoolFlag(clean, "allow-main") {
					return true, "SEN-STD-CI-001 Trust-Once Gate: Human confirmation required before granting main/master auto-push permission."
				}
				if matchesBoolFlag(clean, "allow-edit-tests") {
					return true, "Test Integrity Gate: Human confirmation required before unlocking pre-existing test files via `--allow-edit-tests`."
				}
				// Chặn tự ý bỏ qua vệ sinh kho mã hoặc tự động kéo mã bên thứ ba từ thượng nguồn mà chưa có lệnh người dùng.
				if matchesBoolFlag(clean, "clean-repo") {
					return true, "SEN-STD-CI-001 Hygiene Gate: Human confirmation required before untracking junk files and updating `.gitignore` via `--clean-repo`."
				}
				if matchesBoolFlag(clean, "skip-hygiene") {
					return true, "SEN-STD-CI-001 Hygiene Gate: Human confirmation required before bypassing repository hygiene checks via `--skip-hygiene`."
				}
				if matchesBoolFlag(clean, "sync-upstream") {
					return true, "Supply-Chain Security Gate: Human confirmation required before pulling and syncing upstream companion/reference repositories via `--sync-upstream`."
				}
				if val, ok := extractFlagValue(clean, rest, j, "seo"); ok && val == "off" {
					return true, "SEN-STD-SEO-001 Gate: Human confirmation required before disabling Web SEO checks via `--seo off`."
				}
				if val, ok := extractFlagValue(clean, rest, j, "comments"); ok && val == "off" {
					return true, "SEN-STD-CODE-001 Gate: Human confirmation required before disabling Code Comment checks via `--comments off`."
				}
				if val, ok := extractFlagValue(clean, rest, j, "mode"); ok && val == "personal" {
					return true, "SSDS Governance Mode Gate: Human confirmation required before switching project governance to `--mode personal`."
				}
				if val, ok := extractFlagValue(clean, rest, j, "install-toolchain"); ok && val != "list" {
					return true, "Toolchain Provisioning Gate: Human confirmation required before downloading external toolchains via `--install-toolchain`."
				}
				// Kiểm tra các lệnh con quản trị của `sen sdlc` (approve, exception, impact, review HUMAN_APPROVAL, version --rollback).
				if clean == "sdlc" {
					sawSDLC = true
					continue
				}
				if sawSDLC && (clean == "approve" || clean == "exception" || clean == "impact") {
					return true, "SSDS §17/§21/§27 Governance Gate: Human confirmation required for `sen sdlc " + clean + "`."
				}
				if sawSDLC && clean == "review" {
					sawReview = true
					continue
				}
				if sawReview && (clean == "human_approval" || strings.HasSuffix(clean, "=human_approval")) {
					return true, "SSDS §21 Governance Gate: Human confirmation required for `sen sdlc review --mode HUMAN_APPROVAL`."
				}
				if sawSDLC && clean == "version" {
					sawVersion = true
					continue
				}
				if sawVersion && matchesBoolFlag(clean, "rollback") {
					return true, "SSDS Part II Governance Gate: Human confirmation required for `sen sdlc version --rollback`."
				}
			}
		}
	}
	return false, ""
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
