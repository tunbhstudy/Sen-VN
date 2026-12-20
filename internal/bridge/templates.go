// Tệp templates.go cung cấp mẫu quy tắc AGENTS.md (~25 dòng) cho Sen-VN v1.10.0 + SSDS v1.1.0 và cấu hình hooks.json cho Antigravity.
package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// hookUsesAbsoluteSen bật việc ghi đường dẫn tuyệt đối của sen vào hook dự án. Chỉ bật trên Windows, vì cmd.exe
// và CreateProcess tìm thư mục hiện tại trước PATH: một sen.exe/sen.cmd lạ ở gốc repo sẽ chạy thay cho `sen` trần.
// Biến gói để kiểm thử bật/tắt trên mọi hệ điều hành.
var hookUsesAbsoluteSen = runtime.GOOS == "windows"

// runningSen trả về đường dẫn tệp sen đang chạy (tệp do chính người dùng gọi `sen init`). Không dùng PATH: PATH lúc
// chạy do agent đặt được, nên không phải nguồn tin cậy. Biến gói để kiểm thử thay thế.
var runningSen = os.Executable

// hookShellMeta là các ký tự mà cmd.exe, PowerShell hoặc bash diễn giải đặc biệt; đường dẫn chứa chúng không được ghi vào hook.
const hookShellMeta = "&^%$`()!;|<>'\"*?[]{},="

// hookTempDirs trả về các thư mục tạm của hệ thống: sen chạy từ đó (go run, bản build thử) sẽ sớm bị xóa và nằm ở nơi agent
// ghi được, nên không được ghi vào hook. Biến gói để kiểm thử thay thế.
var hookTempDirs = func() []string { return []string{os.TempDir()} }

// hookFallbackWarning nhận cảnh báo khi trên Windows phải quay về `sen` trần (biến gói để kiểm thử bắt nội dung).
var hookFallbackWarning = func(msg string) { fmt.Fprintln(os.Stderr, msg) }

// hookSenBinary chọn lệnh gọi sen ghi vào hook của dự án root: ngoài Windows là `sen` trần; trên Windows là đường dẫn
// tuyệt đối của tệp sen đang chạy, nếu tệp đó tên sen/sen.exe, nằm ngoài dự án và đường dẫn không có ký tự đặc biệt của shell.
// Không đạt thì dùng `sen` trần và in cảnh báo, vì dạng đó có thể bị sen.exe/sen.cmd ở thư mục hiện tại chạy thay.
//
// Đường dẫn được ghim (lưu có chữ ký HMAC) và chỉ người dùng chạy `sen init` ở terminal mới chọn/đổi được. Agent hay mission
// chạy lại `sen init` thì dùng lại đúng đường dẫn đã ghim (nếu tệp còn đó); chưa có ghim thì dùng `sen` trần kèm cảnh báo.
func hookSenBinary(root string) string {
	if !hookUsesAbsoluteSen {
		return "sen"
	}
	// Bước 1: Agent hoặc mission chạy init -> chỉ dùng lại ghim hợp lệ (tệp còn tồn tại, ngoài dự án), không bao giờ đổi ghim.
	if !hookPinHuman {
		if bin, ok := loadHookPin(root); ok && bin != "sen" {
			if p, ok := pinnedAbsolutePath(root); ok && !pathWithin(root, p) {
				if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
					return bin
				}
			}
		}
		hookFallbackWarning("[SEN HOOKS] warning: only sen init run by you in a terminal (not by an agent or a mission) can choose the sen path written into hooks; no valid pinned path exists, so hooks call bare sen, which cmd.exe may resolve to a sen.exe/sen.cmd in the current folder. Run sen init yourself.")
		return "sen"
	}
	// Bước 2: Người dùng ở terminal -> chọn đường dẫn mới theo luật an toàn rồi ghim lại kèm chữ ký HMAC.
	tok := candidateHookSenBinary(root)
	if err := saveHookPin(root, tok); err != nil {
		hookFallbackWarning(fmt.Sprintf("[SEN HOOKS] warning: cannot save the signed hook path (%v); the tamper check will not trust an absolute sen path until sen init succeeds.", err))
	}
	return tok
}

// candidateHookSenBinary chọn lệnh gọi sen từ tệp sen đang chạy theo các luật an toàn; không đạt thì `sen` trần kèm cảnh báo.
func candidateHookSenBinary(root string) string {
	exe, err := runningSen()
	if err != nil {
		hookFallbackWarning("[SEN HOOKS] warning: cannot locate the running sen binary; hooks call bare sen, which cmd.exe may resolve to a sen.exe/sen.cmd in the current folder. Re-run sen init from an installed sen.")
		return "sen"
	}
	abs, ok := trustedSenCandidate(root, exe)
	if !ok {
		hookFallbackWarning(fmt.Sprintf("[SEN HOOKS] warning: running sen %s is not an installed sen outside the project; hooks call bare sen, which cmd.exe may resolve to a sen.exe/sen.cmd in the current folder. Re-run sen init from an installed sen.", exe))
		return "sen"
	}
	if strings.ContainsAny(abs, hookShellMeta) {
		hookFallbackWarning(fmt.Sprintf("[SEN HOOKS] warning: sen path %s contains shell special characters; hooks call bare sen instead. Install sen in a folder without them and re-run sen init.", abs))
		return "sen"
	}
	if inTempBuildDir(abs) {
		hookFallbackWarning(fmt.Sprintf("[SEN HOOKS] warning: running sen %s is a temporary build (go run or a temp folder); hooks call bare sen instead. Install sen (scripts/install-sen.ps1 -FromClone .) and re-run sen init.", abs))
		return "sen"
	}
	tok := hookPathToken(abs)
	// Ổ đĩa tắt tên ngắn 8.3 thì khoảng trắng còn nguyên: cmd.exe/bash sẽ cắt lệnh ở đó và chạy tệp khác (như D:\My.cmd).
	if strings.ContainsAny(tok, " \t") {
		hookFallbackWarning(fmt.Sprintf("[SEN HOOKS] warning: sen path %s contains spaces and has no 8.3 short name; hooks call bare sen instead. Install sen in a folder without spaces and re-run sen init.", abs))
		return "sen"
	}
	return tok
}

// inTempBuildDir báo path nằm trong thư mục tạm của hệ thống hoặc trong thư mục build tạm go-build của `go run`.
func inTempBuildDir(path string) bool {
	for _, dir := range hookTempDirs() {
		if dir != "" && pathWithin(dir, path) {
			return true
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if strings.HasPrefix(strings.ToLower(seg), "go-build") {
			return true
		}
	}
	return false
}

// trustedSenCandidate chuẩn hóa một đường dẫn sen ứng viên và báo nó dùng được trong hook: tuyệt đối, tồn tại, tên sen/sen.exe, nằm ngoài root.
func trustedSenCandidate(root, path string) (string, bool) {
	if !filepath.IsAbs(path) {
		return "", false
	}
	abs := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	if fi, err := os.Stat(abs); err != nil || fi.IsDir() {
		return "", false
	}
	if base := strings.ToLower(filepath.Base(abs)); base != "sen" && base != "sen.exe" {
		return "", false
	}
	if root != "" && pathWithin(root, abs) {
		return "", false
	}
	return abs, true
}

// pathWithin báo path nằm trong (hoặc trùng) thư mục dir, so sánh không phân biệt hoa thường trên Windows và sau khi giải symlink.
func pathWithin(dir, path string) bool {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if runtime.GOOS == "windows" {
		dir, path = strings.ToLower(dir), strings.ToLower(path)
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// hookPathToken đổi đường dẫn tuyệt đối thành dạng chạy được cả trong cmd.exe, PowerShell và Git Bash: tên ngắn 8.3 khi
// có khoảng trắng (để khỏi cần dấu nháy) và dấu gạch chéo xuôi (bash sẽ nuốt dấu \ nếu không có nháy).
func hookPathToken(abs string) string {
	p := abs
	if strings.ContainsAny(p, " \t") {
		if short := shortPathName(p); !strings.ContainsAny(short, " \t") {
			p = short
		}
	}
	return filepath.ToSlash(p)
}

// agentsMDTemplate định nghĩa quy trình Bookend + Dual-Mode SSDS 9 lệnh, chuẩn SEO/Comment/Security/WebGuard/Watchdog/CI, nhãn phiên bản, tự hành mượt trên WF_FAST và định tuyến Skills.
const agentsMDTemplate = `# Sen-VN v1.10.0 + SSDS v1.1.0 — Deterministic Dual-Mode SDLC & Multi-Standard Protocol (9 Commands)

Always follow this 9-command workflow (` + "`sen`" + ` on PATH or ` + "`./bin/sen`" + `). Only ` + "`sen`" + ` creates verification & governance evidence.

## 1. Dual-Mode SSDS, Proactive Closure & Mandatory Pre-Push Security Audit (SEN-STD-SDLC-001 v1.1.0)
1. **Dual-Mode Auto-Activation (§3.3):** Solo/personal tasks auto-start in ` + "`WF_FAST`" + ` (` + "`P5 -> P6`" + `, zero ` + "`P0..P3`" + ` doc ceremony, full technical guardrails). Team/enterprise repos or critical domains auto-escalate to ` + "`WF_STANDARD | WF_CRITICAL`" + ` (` + "`P0..P9`" + `). Override via ` + "`sen init --mode personal|enterprise`" + ` or ` + "`sen sdlc classify --workflow ...`" + `.
2. **Proactive SDLC Closure & Mandatory Security Audit Before Push/Deploy:** Never stop at ` + "`P5 IN_PROGRESS`" + ` once active requirements verify — for every code/web project (including ` + "`WF_FAST`" + `), run ` + "`security-audit`" + `, auto-fix all discovered vulnerabilities (` + "`<= 3`" + ` repair rounds, re-run ` + "`sen verify`" + `), record ` + "`sen sdlc review --phase P6 --author \"Software Engineer\" --reviewer \"Security Engineer\" --mode INDEPENDENT_AI_REVIEW --ref security-audit --verdict PASS --notes \"...\"`" + `, then run ` + "`sen done [--push]`" + `. Push/deploy commands are blocked until ` + "`security-audit`" + ` passes on the latest verified code state.
3. **Linked Standards:** ` + "`SEN-STD-CODE-001`" + ` (diff-aware comments) + ` + "`SEN-STD-SEO-001`" + ` (` + "`web`" + ` SEO) + ` + "`SEN-STD-SEC-001`" + ` (Fail-Fast env secrets, zero hardcoded passwords/runtime auto-seed shortcuts, proxy tail-IP, ` + "`maxRedirects: 0`" + ` allowlists, adversarial boundary tests, and ` + "`SEC-WEB-GUARD-01`" + ` build-time obfuscation ` + "`javascript-obfuscator`" + ` RC4/` + "`controlFlowFlattening`" + `/` + "`selfDefending`" + `/` + "`debugProtection`" + ` + encrypted ` + "`<body>`" + ` payload + ` + "`<head>`" + ` Console getter trap on ` + "`web`" + ` projects with ` + "`localhost`" + ` & mobile exemption) + ` + "`SEN-STD-CI-001`" + ` (Trust-Once push & ` + "`<= 3`" + ` CI repair rounds).

## 2. Bookend Implementation, Verification & Delivery Commands
1. **Orient & Intake:** Run ` + "`sen brief`" + ` at session start; capture intent via ` + "`sen intake --quote \"<exact>\" --req \"<summary>\" [--bugfix] [--security] [--vn-law] [--express]`" + `.
2. **Begin:** Declare requirement links & exact file scope: ` + "`sen begin <task_id> --reqs R1 --files path/a.go,path/a_test.go [--phase P5] [--kind feature|bugfix|ui]`" + `.
3. **Verify / Undo / Done:** ` + "`sen verify <task_id> [--skip-seo] [--skip-comments] [--skip-security] -- <bin> [args...]`" + ` (` + "`<= 3`" + ` repair rounds), ` + "`sen undo [task_id]`" + `, ` + "`sen status [--approve] [--rekey-hmac] [--set-timeout <seconds>] [--approve-auto-push-main]`" + `, ` + "`sen done [--skip-security] [--push] [--allow-main] [--watch-ci]`" + `.

## 3. Non-Negotiable Guardrails & Progressive Companion Routing
- **Version Badge, Language Lock, Panoramic Reading (Mode A), 10-Min Watchdog & In-Flight Execution Narration:** Whenever Sen is invoked, display ` + "`[Sen-VN v1.10.0]`" + ` at the start of your reply. Mirror the user's language 100% (never mix languages or paste foreign-language skill menus). Read all items in multi-part prompts upfront; answer every question and confirm understanding of ALL items in your opening response (execute already-agreed parts immediately, pause for confirmation before coding large new specs). For non-daemon background commands, set ` + "`NotificationTimeoutSeconds: 600`" + ` (10 min); if still running/stalled at 10 min, inspect logs, kill, auto-fix, and resume (` + "`<= 3`" + ` rounds). **Narrate IN-FLIGHT:** before each batch of edit/write/command tool calls, emit 1–2 short visible sentences explaining what you are about to do, why, and which files are touched — never run a silent tool chain and only explain at the end.
- **Anti-Unit-Test-Illusion & Zero Convenience Shortcuts:** Passing unit tests only prove happy-path logic — for auth/proxy/crawler/API surfaces, write adversarial tests (spoofed ` + "`X-Forwarded-For`" + ` chains, DNS rebinding/302 redirects) and fail fast on missing env vars instead of shipping default credentials or runtime seed backdoors.
- Never edit ` + "`.sen/`" + `, cross subprojects, bypass ` + "`--skip-seo`/`--skip-comments`/`--skip-security`/`--skip-hygiene`" + ` without human confirmation, stage ` + "`.env`" + `/keys/junk, claim ` + "`PASS`" + ` without evidence, or mutate locked tests / raw media (` + "`raw/`" + `, ` + "`master/`" + `, ` + "`footage/`" + `, ` + "`originals/`" + `).
- **Unattended Autonomy (never block on the user):** Never ask the user and wait. With ` + "`sen status --autonomy on`" + ` (or inside ` + "`sen mission`" + `) Sen auto-approves routine risk and defers only DB schema/data deletion, secrets, payments and self-approval to ` + "`.sen/decisions.json`" + `. On a ` + "`[SEN AUTONOMY] Deferred D-n`" + ` denial do NOT retry or work around it — continue independent work and list pending decisions at the end. Never run ` + "`--decide`/`--autonomy`/`--sync-baseline`/`--approve`/`--skip-*`" + ` yourself; if ` + "`sen begin`" + ` reports a pre-begin edit, restore the file (` + "`git checkout -- <file>`" + `), begin, then re-apply inside the task.
- Route installed companions: ` + "`sen-dialectical`" + `, ` + "`systematic-debugging`" + ` (` + "`--bugfix`" + `), ` + "`brainstorming`" + ` + ` + "`writing-plans`" + `, ` + "`security-audit`" + ` (mandatory before push/deploy on code/web), ` + "`vn-law-check`" + ` (` + "`--vn-law`" + `), ` + "`sen-skill-capture`" + `.
`

// RenderAgentsMD trả về nội dung chuẩn của tệp AGENTS.md khi khởi tạo dự án.
func RenderAgentsMD() string {
	return agentsMDTemplate
}

// RenderAntigravityHooksMap xây dựng cấu trúc 4 sự kiện vòng đời mặc định dùng tên lệnh "sen" trên PATH.
func RenderAntigravityHooksMap() map[string]any {
	return RenderAntigravityHooksMapWithBin("sen")
}

// RenderAntigravityHooksMapWithBin xây dựng cấu trúc 4 sự kiện vòng đời Antigravity trỏ tới đường dẫn thực thi senBin chỉ định.
func RenderAntigravityHooksMapWithBin(senBin string) map[string]any {
	bin := strings.TrimSpace(senBin)
	if bin == "" {
		bin = "sen"
	} else if strings.ContainsAny(bin, " \t") && !strings.HasPrefix(bin, "\"") {
		bin = fmt.Sprintf("%q", bin)
	}
	return map[string]any{
		"SessionStart": []map[string]any{
			{
				"type":    "command",
				"command": bin + " brief --hook SessionStart",
			},
		},
		"PreInvocation": []map[string]any{
			{
				"type":    "command",
				"command": bin + " brief --hook PreInvocation",
			},
		},
		"PreToolUse": []map[string]any{
			{
				"matcher": "*",
				"hooks": []map[string]any{
					{
						"type":    "command",
						"command": bin + " brief --hook PreToolUse",
					},
				},
			},
		},
		"Stop": []map[string]any{
			{
				"type":    "command",
				"command": bin + " brief --hook Stop",
			},
		},
	}
}

// WriteAntigravityHooksFile hợp nhất mục cấu hình "sen-vn" vào tệp hooks.json (dọn khóa cũ "sen-mvp") mà không xóa các hook khác.
func WriteAntigravityHooksFile(hooksPath string) error {
	existing := make(map[string]any)
	if raw, err := os.ReadFile(hooksPath); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &existing)
	}
	delete(existing, "sen-mvp")
	// Gốc dự án là thư mục cha của .agents; dùng để không bao giờ ghi đường dẫn sen nằm trong dự án.
	existing["sen-vn"] = RenderAntigravityHooksMapWithBin(hookSenBinary(filepath.Dir(filepath.Dir(hooksPath))))
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(hooksPath, append(data, '\n'), 0o644)
}

// claudePreToolUseMatcher giới hạn hook PreToolUse của Claude Code vào công cụ shell/ghi tệp (công cụ chỉ đọc không cần gọi Sen).
const claudePreToolUseMatcher = "Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit"

// senHookMarker nhận diện lệnh hook do Sen sinh ra để hợp nhất idempotent mà không xóa hook khác của người dùng.
const senHookMarker = "brief --hook"

// RenderClaudeCompatibleHooks dựng khối "hooks" theo schema Claude Code/Codex (SessionStart, UserPromptSubmit, PreToolUse, Stop) cho Harness chỉ định.
func RenderClaudeCompatibleHooks(senBin, harness, preToolMatcher string) map[string]any {
	bin := strings.TrimSpace(senBin)
	if bin == "" {
		bin = "sen"
	} else if strings.ContainsAny(bin, " \t") && !strings.HasPrefix(bin, "\"") {
		bin = fmt.Sprintf("%q", bin)
	}
	entry := func(event, matcher string) []any {
		group := map[string]any{
			"hooks": []any{map[string]any{
				"type":    "command",
				"command": fmt.Sprintf("%s brief --hook %s --harness %s", bin, event, harness),
				"timeout": 30,
			}},
		}
		if matcher != "" {
			group["matcher"] = matcher
		}
		return []any{group}
	}
	return map[string]any{
		"SessionStart":     entry("SessionStart", ""),
		"UserPromptSubmit": entry("UserPromptSubmit", ""),
		"PreToolUse":       entry("PreToolUse", preToolMatcher),
		"Stop":             entry("Stop", ""),
	}
}

// mergeSenHooksIntoFile hợp nhất khối hook của Sen vào tệp JSON (settings.json / hooks.json), giữ nguyên mọi khóa và hook khác của người dùng.
func mergeSenHooksIntoFile(path string, senHooks map[string]any) error {
	// Bước 1: Đọc tệp hiện có; từ chối ghi đè nếu JSON hỏng để không phá cấu hình người dùng.
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if jErr := json.Unmarshal(raw, &doc); jErr != nil {
			return fmt.Errorf("refusing to overwrite unparsable %s: %w", path, jErr)
		}
	}
	hooks, _ := doc["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	// Bước 2: Với mỗi sự kiện, giữ hook của người dùng, bỏ hook Sen cũ và gắn hook Sen mới (idempotent).
	for event, groups := range senHooks {
		var kept []any
		if existing, ok := hooks[event].([]any); ok {
			for _, g := range existing {
				if !groupIsSenHook(g) {
					kept = append(kept, g)
				}
			}
		}
		hooks[event] = append(kept, groups.([]any)...)
	}
	// Bước 3: Ghi lại tệp JSON đã hợp nhất.
	doc["hooks"] = hooks
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// groupIsSenHook kiểm tra một nhóm hook có chứa lệnh do Sen sinh ra hay không.
func groupIsSenHook(g any) bool {
	group, ok := g.(map[string]any)
	if !ok {
		return false
	}
	// Một nhóm được coi là của Sen nếu bất kỳ lệnh con nào chứa dấu hiệu "brief --hook".
	inner, _ := group["hooks"].([]any)
	for _, h := range inner {
		if hm, ok := h.(map[string]any); ok {
			if cmd, _ := hm["command"].(string); strings.Contains(cmd, senHookMarker) {
				return true
			}
		}
	}
	return false
}

// ensureClaudeMDImportsAgents tạo/bổ sung CLAUDE.md với dòng @AGENTS.md để Claude Code nạp cùng bộ quy tắc mà Codex/Antigravity đọc (trả về true nếu tệp vừa được ghi).
func ensureClaudeMDImportsAgents(root string) (bool, error) {
	path := filepath.Join(root, "CLAUDE.md")
	raw, err := os.ReadFile(path)
	if err == nil {
		if strings.Contains(string(raw), "@AGENTS.md") {
			return false, nil
		}
		return true, os.WriteFile(path, append([]byte("@AGENTS.md\n\n"), raw...), 0o644)
	}
	return true, os.WriteFile(path, []byte("@AGENTS.md\n"), 0o644)
}

// WriteHarnessWiring nối Sen vào các Harness được chọn (all = claude + codex; agy ghi .agents/hooks.json), trả về danh sách đã ghi và các tệp dự án vừa tạo/sửa (cần nâng __BASELINE__).
func WriteHarnessWiring(root, selection string) ([]string, []string, error) {
	var touched []string
	// Bước 1: Phân giải danh sách Harness được chọn (all = claude + codex; none = bỏ qua).
	want := map[string]bool{}
	for _, part := range strings.Split(strings.ToLower(selection), ",") {
		switch strings.TrimSpace(part) {
		case "", "all":
			want[HarnessClaude], want[HarnessCodex] = true, true
		case "none":
			return nil, nil, nil
		default:
			if h := NormalizeHarness(part); h != HarnessAuto {
				want[h] = true
			}
		}
	}
	// Bước 2: Ghi cấu hình hook cho từng Harness và ghi nhận tệp dự án vừa tạo/sửa để nâng __BASELINE__.
	var wired []string
	senBin := hookSenBinary(root)
	if want[HarnessClaude] {
		if err := mergeSenHooksIntoFile(filepath.Join(root, ".claude", "settings.json"),
			RenderClaudeCompatibleHooks(senBin, HarnessClaude, claudePreToolUseMatcher)); err != nil {
			return wired, touched, err
		}
		changed, err := ensureClaudeMDImportsAgents(root)
		if err != nil {
			return wired, touched, err
		}
		if changed {
			touched = append(touched, "CLAUDE.md")
		}
		wired = append(wired, "claude(.claude/settings.json+CLAUDE.md)")
	}
	if want[HarnessCodex] {
		if err := mergeSenHooksIntoFile(filepath.Join(root, ".codex", "hooks.json"),
			RenderClaudeCompatibleHooks(senBin, HarnessCodex, "")); err != nil {
			return wired, touched, err
		}
		wired = append(wired, "codex(.codex/hooks.json)")
	}
	if want[HarnessAgy] {
		if err := WriteAntigravityHooksFile(filepath.Join(root, ".agents", "hooks.json")); err != nil {
			return wired, touched, err
		}
		wired = append(wired, "agy(.agents/hooks.json)")
	}
	// Bước 3: Ghi nhận Harness đã nối để `sen verify/done` và mission phát hiện khi hook bị gỡ.
	var names []string
	for _, h := range []string{HarnessClaude, HarnessCodex, HarnessAgy} {
		if want[h] {
			names = append(names, h)
		}
	}
	if err := recordHarnessWiring(root, names); err != nil {
		return wired, touched, err
	}
	return wired, touched, nil
}
