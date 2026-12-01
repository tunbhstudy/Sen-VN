// Tệp templates.go cung cấp mẫu quy tắc AGENTS.md (~25 dòng) cho Sen-VN v1.7.0 + SSDS v1.1.0 và cấu hình hooks.json cho Antigravity.
package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// agentsMDTemplate định nghĩa quy trình Bookend + Dual-Mode SSDS 9 lệnh, chuẩn SEO/Comment/Security/WebGuard/Watchdog/CI, nhãn phiên bản, tự hành mượt trên WF_FAST và định tuyến Skills.
const agentsMDTemplate = `# Sen-VN v1.7.0 + SSDS v1.1.0 — Deterministic Dual-Mode SDLC & Multi-Standard Protocol (9 Commands)

Always follow this 9-command workflow (` + "`sen`" + ` on PATH or ` + "`./bin/sen`" + `). Only ` + "`sen`" + ` creates verification & governance evidence.

## 1. Dual-Mode SSDS, Proactive Closure & Mandatory Pre-Push Security Audit (SEN-STD-SDLC-001 v1.1.0)
1. **Dual-Mode Auto-Activation (§3.3):** Solo/personal tasks auto-start in ` + "`WF_FAST`" + ` (` + "`P5 -> P6`" + `, zero ` + "`P0..P3`" + ` doc ceremony, full technical guardrails). Team/enterprise repos or critical domains auto-escalate to ` + "`WF_STANDARD | WF_CRITICAL`" + ` (` + "`P0..P9`" + `). Override via ` + "`sen init --mode personal|enterprise`" + ` or ` + "`sen sdlc classify --workflow ...`" + `.
2. **Proactive SDLC Closure & Mandatory Security Audit Before Push/Deploy:** Never stop at ` + "`P5 IN_PROGRESS`" + ` once active requirements verify — for every code/web project (including ` + "`WF_FAST`" + `), run ` + "`security-audit`" + `, auto-fix all discovered vulnerabilities (` + "`<= 3`" + ` repair rounds, re-run ` + "`sen verify`" + `), record ` + "`sen sdlc review --phase P6 --author \"Software Engineer\" --reviewer \"Security Engineer\" --mode INDEPENDENT_AI_REVIEW --ref security-audit --verdict PASS --notes \"...\"`" + `, then run ` + "`sen done [--push]`" + `. Push/deploy commands are blocked until ` + "`security-audit`" + ` passes on the latest verified code state.
3. **Linked Standards:** ` + "`SEN-STD-CODE-001`" + ` (diff-aware comments) + ` + "`SEN-STD-SEO-001`" + ` (` + "`web`" + ` SEO) + ` + "`SEN-STD-SEC-001`" + ` (Fail-Fast env secrets, zero hardcoded passwords/runtime auto-seed shortcuts, proxy tail-IP, ` + "`maxRedirects: 0`" + ` allowlists, adversarial boundary tests, and ` + "`SEC-WEB-GUARD-01`" + ` build-time obfuscation ` + "`javascript-obfuscator`" + ` RC4/` + "`controlFlowFlattening`" + `/` + "`selfDefending`" + `/` + "`debugProtection`" + ` + encrypted ` + "`<body>`" + ` payload + ` + "`<head>`" + ` Console getter trap on ` + "`web`" + ` projects with ` + "`localhost`" + ` & mobile exemption) + ` + "`SEN-STD-CI-001`" + ` (Trust-Once push & ` + "`<= 3`" + ` CI repair rounds).

## 2. Bookend Implementation, Verification & Delivery Commands
1. **Orient & Intake:** Run ` + "`sen brief`" + ` at session start; capture intent via ` + "`sen intake --quote \"<exact>\" --req \"<summary>\" [--bugfix] [--security] [--vn-law] [--express]`" + `.
2. **Begin:** Declare requirement links & exact file scope: ` + "`sen begin <task_id> --reqs R1 --files path/a.go,path/a_test.go [--phase P5] [--kind feature|bugfix|ui]`" + `.
3. **Verify / Undo / Done:** ` + "`sen verify <task_id> [--skip-seo] [--skip-comments] [--skip-security] -- <bin> [args...]`" + ` (` + "`<= 3`" + ` repair rounds), ` + "`sen undo [task_id]`" + `, ` + "`sen status [--approve] [--rekey-hmac] [--approve-auto-push-main]`" + `, ` + "`sen done [--skip-security] [--push] [--allow-main] [--watch-ci]`" + `.

## 3. Non-Negotiable Guardrails & Progressive Companion Routing
- **Version Badge, Language Lock, Panoramic Reading (Mode A), 10-Min Watchdog & Execution Narration:** Whenever Sen is invoked, display ` + "`[Sen-VN v1.7.0]`" + ` at the start of your reply. Mirror the user's language 100% (never mix languages or paste foreign-language skill menus). Read all items in multi-part prompts upfront; answer every question and confirm understanding of ALL items in your opening response (execute already-agreed parts immediately, pause for confirmation before coding large new specs). For non-daemon background commands, set ` + "`NotificationTimeoutSeconds: 600`" + ` (10 min); if still running/stalled at 10 min, inspect logs, kill, auto-fix, and resume (` + "`<= 3`" + ` rounds). Before major edits or commands, briefly explain what you are doing, why, and which files are touched.
- **Anti-Unit-Test-Illusion & Zero Convenience Shortcuts:** Passing unit tests only prove happy-path logic — for auth/proxy/crawler/API surfaces, write adversarial tests (spoofed ` + "`X-Forwarded-For`" + ` chains, DNS rebinding/302 redirects) and fail fast on missing env vars instead of shipping default credentials or runtime seed backdoors.
- Never edit ` + "`.sen/`" + `, cross subprojects, bypass ` + "`--skip-seo`/`--skip-comments`/`--skip-security`/`--skip-hygiene`" + ` without human confirmation, stage ` + "`.env`" + `/keys/junk, claim ` + "`PASS`" + ` without evidence, or mutate locked tests / raw media (` + "`raw/`" + `, ` + "`master/`" + `, ` + "`footage/`" + `, ` + "`originals/`" + `).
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
	existing["sen-vn"] = RenderAntigravityHooksMap()
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(hooksPath, append(data, '\n'), 0o644)
}
