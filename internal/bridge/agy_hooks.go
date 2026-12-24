// Tệp agy_hooks.go thực thi giao thức JSON stdin/stdout cho 4 sự kiện vòng đời của Antigravity (SessionStart, PreInvocation, PreToolUse, Stop).
package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/archive"
	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/standards/security"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// hookPayload ánh xạ cấu trúc JSON camelCase (Antigravity) và snake_case (Claude/Codex) truyền qua stdin.
type hookPayload struct {
	HookEventName     string         `json:"hookEventName"`
	HookEventNameAlt  string         `json:"hook_event_name"`
	InvocationNum     int            `json:"invocationNum"`
	LastUserInput     string         `json:"lastUserInput"`
	Prompt            string         `json:"prompt"`
	UserPrompt        string         `json:"user_prompt"`
	Cwd               string         `json:"cwd"`
	WorkspacePaths    []string       `json:"workspacePaths"`
	WorkspacePathsAlt []string       `json:"workspace_paths"`
	TerminationReason string         `json:"terminationReason"`
	FullyIdle         *bool          `json:"fullyIdle"`
	ToolCall          *hookToolCall  `json:"toolCall"`
	ToolName          string         `json:"toolName"`
	ToolNameAlt       string         `json:"tool_name"`
	ToolInput         map[string]any `json:"toolInput"`
	ToolInputAlt      map[string]any `json:"tool_input"`
}

// hookToolCall mô tả tên công cụ và tập tham số sắp được Agent gọi trong sự kiện PreToolUse.
type hookToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// shellToolNames liệt kê tên công cụ thực thi lệnh shell trên nhiều Harness (Antigravity, Claude Code, Cursor, Codex).
var shellToolNames = map[string]bool{
	"run_command":       true,
	"bash":              true,
	"shell":             true,
	"execute_command":   true,
	"run_shell_command": true,
	"terminal":          true,
	"exec":              true,
	"powershell":        true,
	"exec_command":      true,
	"local_shell":       true,
	"unified_exec":      true,
	"shell_command":     true,
	"write_stdin":       true,
}

// writeToolNames liệt kê các công cụ chỉnh sửa tệp tin đa Harness cần được kiểm soát phạm vi (scope_files) trước khi chạy.
var writeToolNames = map[string]bool{
	"write_file":                 true,
	"edit_file":                  true,
	"replace_file_content":       true,
	"multi_replace_file_content": true,
	"create_file":                true,
	"delete_file":                true,
	"write":                      true,
	"edit":                       true,
	"multiedit":                  true,
	"notebookedit":               true,
	"patch_file":                 true,
	"apply_patch":                true,
	"str_replace_editor":         true,
}

// IsGuardedPreToolUseTool kiểm tra nhanh một tên công cụ có cần mở SQLite để kiểm duyệt tại PreToolUse hay không (fast-path).
func IsGuardedPreToolUseTool(toolName string) bool {
	t := strings.ToLower(strings.TrimSpace(toolName))
	return shellToolNames[t] || writeToolNames[t]
}

// terminalStopBypass liệt kê các nguyên nhân dừng bất khả kháng không được phép chặn lặp vô hạn tại Stop hook.
var terminalStopBypass = map[string]bool{
	"USER_CANCELED":             true,
	"ERROR":                     true,
	"MAX_INVOCATIONS":           true,
	"MAX_FORCED_INVOCATIONS":    true,
	"MAX_TOKEN_BUDGET_EXCEEDED": true,
	"TERMINAL_CUSTOM_HOOK":      true,
	"TERMINAL_STEP_TYPE":        true,
	"INJECTED_RESPONSE":         true,
}

// HandleAntigravityHook đọc JSON từ stdin và ghi phản hồi JSON chuẩn Antigravity ra stdout.
func HandleAntigravityHook(st *storage.Store, root string, stdin io.Reader, stdout io.Writer) error {
	return HandleAntigravityHookWithEvent(st, root, "", stdin, stdout)
}

// HandleAntigravityHookWithEvent điều phối xử lý sự kiện hook với tên sự kiện dự phòng từ dòng lệnh.
func HandleAntigravityHookWithEvent(st *storage.Store, root, fallbackEvent string, stdin io.Reader, stdout io.Writer) error {
	// Bước 1: Giải mã payload; JSON hỏng ở PreToolUse thì từ chối (fail-closed), ở Stop thì cho dừng để tránh kẹt phiên.
	var p hookPayload
	if stdin != nil {
		raw, err := io.ReadAll(stdin)
		if err == nil && len(strings.TrimSpace(string(raw))) > 0 {
			if jsonErr := json.Unmarshal(raw, &p); jsonErr != nil {
				ev := strings.TrimSpace(fallbackEvent)
				if ev == "PreToolUse" {
					return writeJSON(stdout, map[string]any{
						"decision": "deny",
						"reason":   "Malformed PreToolUse JSON payload rejected by Sen (fail-closed).",
					})
				}
				if ev == "Stop" {
					return writeJSON(stdout, map[string]any{"decision": "allow"})
				}
				return writeJSON(stdout, map[string]any{})
			}
		}
	}

	// Bước 2: Hợp nhất trường snake_case/camelCase, xác định sự kiện và dự án đích rồi định tuyến tới bộ xử lý tương ứng.
	normalizeHookPayload(&p)
	event := strings.TrimSpace(p.HookEventName)
	if event == "" {
		event = strings.TrimSpace(fallbackEvent)
	}

	effStore, effRoot, payloadRoot, cleanup := resolveHookWorkspace(st, root, p)
	defer cleanup()

	// Kiểm tra hook Sen còn nguyên ở đầu phiên/lượt và lúc dừng; vấn đề được ghi vào nhật ký dính để tắt-rồi-khôi-phục hook vẫn bị phát hiện khi verify/done.
	if effRoot != "" && (event == "SessionStart" || event == "UserPromptSubmit" || event == "PreInvocation" || event == "Stop") {
		_ = CheckAndRecordHarnessWiring(effRoot)
	}
	switch event {
	case "SessionStart":
		return handleSessionStart(effStore, effRoot, stdout)
	case "PreInvocation", "UserPromptSubmit":
		return handlePreInvocation(effStore, effRoot, p, stdout)
	case "PreToolUse":
		return handlePreToolUse(effStore, effRoot, payloadRoot, p, stdout)
	case "Stop":
		return handleStopHook(effStore, effRoot, p, stdout)
	default:
		return writeJSON(stdout, map[string]any{})
	}
}

// handleSessionStart bơm bản tóm tắt ngữ cảnh, thông báo cập nhật kho tham chiếu 24h (nếu có) và chỉ thị khóa ngôn ngữ vào đầu phiên.
func handleSessionStart(st *storage.Store, root string, stdout io.Writer) error {
	if st == nil {
		return writeJSON(stdout, map[string]any{})
	}
	lang := ResolveAndPersistLanguage(root, "", ReadConfiguredLanguage(root))
	brief := FormatBrief(st, root, "")
	if upNotice := MaybeBuildPeriodicUpstreamNotice(root); upNotice != "" {
		brief += upNotice + "\n"
	}
	brief += BuildNarrationLanguageDirective(lang)
	return writeJSON(stdout, map[string]any{
		"injectSteps": []map[string]any{
			{"systemMessage": map[string]any{"systemMessage": brief}},
		},
	})
}

// handlePreInvocation tự động nhận diện yêu cầu phần mềm, khóa ngôn ngữ người dùng và bơm nhắc định kỳ chống lãng quên trong lượt dài.
func handlePreInvocation(st *storage.Store, root string, p hookPayload, stdout io.Writer) error {
	prompt := redact.ScrubText(strings.TrimSpace(p.LastUserInput))
	lang := ResolveAndPersistLanguage(root, prompt, ReadConfiguredLanguage(root))
	// 1. Bảo vệ thư mục mẹ đa dự án (umbrella workspace): không tự tạo .sen tại gốc mẹ nhưng vẫn giữ chỉ thị ngôn ngữ/giải thích.
	if st == nil && root != "" && workspace.IsUmbrellaMultiProjectDir(root) {
		isNewPrompt := prompt != "" && umbrellaPromptChanged(root, prompt)
		if isNewPrompt && ssds.DetectSoftwareIntent(root, prompt).IsSoftwareRequest {
			guide := fmt.Sprintf(
				"[SSDS Multi-Project Isolation] %q is an umbrella workspace containing independent child projects. Do NOT initialize `.sen/state.db` at the umbrella root; target the specific child project directory (`sen --project <subdir> sdlc classify` or edit files inside `<subdir>/`).\n%s",
				root, BuildPromptNarrationDirective(lang, prompt),
			)
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": guide}},
				},
			})
		}
		if isNewPrompt || (p.InvocationNum > 1 && p.InvocationNum%narrationRefreshInterval == 0) {
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": BuildPromptNarrationDirective(lang, prompt)}},
				},
			})
		}
		return writeJSON(stdout, map[string]any{})
	}
	// 2. Tự động kích hoạt Dual-Mode SSDS nếu dự án chưa có hồ sơ và câu nhắc thuộc nhóm phát triển phần mềm.
	if prompt != "" && root != "" && shouldAttemptAutoSSDS(st) {
		govMode := "auto"
		if cfg, exists, cErr := workspace.VerifySignedConfig(root); cErr == nil && exists && cfg != nil && strings.TrimSpace(cfg.GovernanceMode) != "" {
			govMode = cfg.GovernanceMode
		}
		det := ssds.DetectSoftwareIntentWithMode(root, prompt, govMode)
		if det.IsSoftwareRequest {
			return autoBootstrapAndInjectSSDS(st, root, prompt, det, stdout)
		}
		if st == nil {
			return writeJSON(stdout, map[string]any{})
		}
	}
	if st == nil {
		return writeJSON(stdout, map[string]any{})
	}

	// 3. Lưu câu nhắc mới nhất, kích hoạt --express nếu có ủy quyền (fail-closed khi config hỏng chữ ký) và bơm nhắc định kỳ mỗi 6 lượt tool-call chống lãng quên.
	prevPrompt := savePromptIfChanged(root, prompt)
	expressAuthorized := prompt != "" && ContainsExpressPhrase(prompt)
	configTamperErr := error(nil)
	expressRefused := false
	if expressAuthorized && root != "" {
		tier := ""
		if proj, _ := st.GetSSDSProject(); proj != nil {
			tier = proj.WorkflowTier
		}
		// Review P1/P2 (B1): trên dự án enterprise/WF_STANDARD+ câu nhắc không tự bật express (payload có thể bị agent giả).
		if expressFromPromptRefused(root, tier) {
			expressAuthorized, expressRefused = false, true
		} else {
			configTamperErr = WriteSignedRuntimeConfig(root, true, "")
			if configTamperErr != nil {
				expressAuthorized = false
			}
		}
	}
	if prompt == prevPrompt && (prompt != "" || prevPrompt != "" || p.InvocationNum > 1) {
		// Nhánh prompt lặp vẫn phải chuyển cảnh báo tamper tới người dùng (trước đây trả về sớm và nuốt cảnh báo).
		if configTamperErr != nil {
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": ConfigTamperAlert + BuildNarrationLanguageDirective(lang)}},
				},
			})
		}
		if p.InvocationNum%narrationRefreshInterval == 0 {
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": BuildNarrationLanguageDirective(lang)}},
				},
			})
		}
		return writeJSON(stdout, map[string]any{})
	}

	msg := FormatBrief(st, root, "")
	if configTamperErr != nil {
		msg += ConfigTamperAlert
	}
	if prompt != "" {
		msg += "Note: Verbatim prompt saved to .sen/last_prompt.txt (`sen intake --req \"...\"` auto-loads quote if --quote is omitted)."
		if expressAuthorized {
			msg += "\nExpress Authorization Detected: User delegated autonomous execution — pass `--express` on `sen intake` and `sen begin` (still brakes on file deletions or critical .env/auth/payment/schema paths)."
		}
		if expressRefused {
			msg += "\n" + ExpressPromptRefusedHint
		}
	}
	msg += "\n" + BuildPromptNarrationDirective(lang, prompt)
	return writeJSON(stdout, map[string]any{
		"injectSteps": []map[string]any{
			{"systemMessage": map[string]any{"systemMessage": msg}},
		},
	})
}

// savePromptIfChanged ghi lại câu nhắc của người dùng vào .sen/last_prompt.txt và trả về câu nhắc liền trước.
func savePromptIfChanged(root, prompt string) string {
	if root == "" {
		return ""
	}
	promptFile := filepath.Join(root, ".sen", "last_prompt.txt")
	prevPrompt := ""
	if oldBytes, err := os.ReadFile(promptFile); err == nil {
		prevPrompt = strings.TrimSpace(string(oldBytes))
	}
	if prompt != "" && prompt != prevPrompt {
		if err := os.MkdirAll(filepath.Dir(promptFile), 0o755); err == nil {
			_ = os.WriteFile(promptFile, []byte(prompt), 0o644)
		}
	}
	return prevPrompt
}

// umbrellaPromptChanged chỉ lưu SHA-256 của câu nhắc (không lưu nguyên văn, quyền 0600) tại thư mục tạm để nhận biết lượt mới ở thư mục mẹ mà không rò rỉ nội dung người dùng.
func umbrellaPromptChanged(root, prompt string) bool {
	if root == "" || prompt == "" {
		return false
	}
	rootSum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(root))))
	stateFile := filepath.Join(os.TempDir(), "sen-umbrella-"+hex.EncodeToString(rootSum[:8])+".sha256")
	promptSum := sha256.Sum256([]byte(prompt))
	digest := hex.EncodeToString(promptSum[:])
	if oldBytes, err := os.ReadFile(stateFile); err == nil && strings.TrimSpace(string(oldBytes)) == digest {
		return false
	}
	_ = os.WriteFile(stateFile, []byte(digest), 0o600)
	return true
}

// handleStopHook yêu cầu hoàn tất task OPEN, cho phép dừng khi chạm QUARANTINE 3/3 và tự động đồng bộ tệp trạng thái SSDS cuối lượt.
func handleStopHook(st *storage.Store, root string, p hookPayload, stdout io.Writer) error {
	if st == nil {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if p.FullyIdle != nil && !*p.FullyIdle {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if terminalStopBypass[strings.ToUpper(strings.TrimSpace(p.TerminationReason))] {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if open := findOpenTask(st); open != nil {
		if failed, _ := workspace.ActiveFailedVerifyCount(st, root, open.ID); failed >= workspace.MaxRepairRounds {
			if proj, _ := st.GetSSDSProject(); proj != nil {
				_ = ssds.SyncProjectStateFiles(st, root)
			}
			return writeJSON(stdout, map[string]any{"decision": "allow"})
		}
		return writeJSON(stdout, map[string]any{
			"decision": "continue",
			"reason":   fmt.Sprintf("Sen task %q is still OPEN. Run `sen verify %s -- <cmd>` or `sen undo %s` before ending turn.", open.ID, open.ID, open.ID),
		})
	}
	if proj, _ := st.GetSSDSProject(); proj != nil {
		_ = ssds.SyncProjectStateFiles(st, root)
	}
	// Nhắc đóng pha một lần duy nhất nếu vừa verify xong 100% yêu cầu mà AI định dừng sớm tại P5 IN_PROGRESS.
	if closureReason := ConsumeClosurePending(st, root); closureReason != "" {
		return writeJSON(stdout, map[string]any{
			"decision": "continue",
			"reason":   closureReason,
		})
	}
	// Quét sao lưu thụ động các cuộc trò chuyện đã im lặng >= 4h (giới hạn 15 phút/lần, không chặn luồng).
	archive.MaybeBackgroundSweep()
	return writeJSON(stdout, map[string]any{"decision": "allow"})
}

// handlePreToolUse chặn lệnh shell can thiệp vào .sen/, chặn ffmpeg/magick ghi đè raw media và kiểm soát công cụ ghi tệp theo dự án.
func handlePreToolUse(st *storage.Store, root, payloadRoot string, p hookPayload, stdout io.Writer) error {
	tc := p.ToolCall
	if tc == nil && strings.TrimSpace(p.ToolName) != "" {
		tc = &hookToolCall{Name: p.ToolName, Args: p.ToolInput}
	}
	if tc == nil {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	toolName := strings.ToLower(strings.TrimSpace(tc.Name))

	// Bước 1: Kiểm duyệt công cụ chạy lệnh shell (chặn đụng .sen, biến môi trường nội bộ, raw media và push/deploy chưa qua security-audit).
	if shellToolNames[toolName] {
		cmdLine := extractStringArg(tc.Args, "CommandLine", "command", "cmd", "script", "chars")
		if cmdLine == "" {
			// Codex truyền lệnh dạng mảng argv (["powershell","-Command","..."]).
			cmdLine = joinArgvArg(tc.Args, "command", "cmd")
		}
		if hookReason := commandTamperHookConfig(cmdLine); hookReason != "" {
			return writeJSON(stdout, map[string]any{"decision": "deny", "reason": hookReason})
		}
		if hookCallReason := commandInvokesSenHook(cmdLine); hookCallReason != "" {
			return writeJSON(stdout, map[string]any{"decision": "deny", "reason": hookCallReason})
		}
		if nestedReason := commandLaunchesHookFreeHarness(cmdLine); nestedReason != "" {
			return writeJSON(stdout, map[string]any{"decision": "deny", "reason": nestedReason})
		}
		if shadowReason := commandWritesShadowSen(cmdLine); shadowReason != "" {
			return writeJSON(stdout, map[string]any{"decision": "deny", "reason": shadowReason})
		}
		if commandTouchesDotSen(cmdLine) {
			return writeJSON(stdout, map[string]any{
				"decision": "deny",
				"reason":   "Direct shell access to .sen/ or internal ledger files is blocked by Sen; use `sen` CLI subcommands.",
			})
		}
		if envReason := commandOverridesProtectedEnv(cmdLine); envReason != "" {
			return writeJSON(stdout, map[string]any{
				"decision": "deny",
				"reason":   envReason,
			})
		}
		if rawReason := commandMutatesRawMedia(cmdLine); rawReason != "" {
			return writeJSON(stdout, map[string]any{
				"decision": "deny",
				"reason":   rawReason,
			})
		}
		if dec, secReason := enforcePrePushSecurityAuditGate(st, root, payloadRoot, cmdLine); dec != "" {
			return writeJSON(stdout, map[string]any{
				"decision": dec,
				"reason":   secReason,
			})
		}
		if st != nil {
			if proj, _ := st.GetSSDSProject(); proj != nil {
				p := strings.ToUpper(proj.CurrentPhase)
				if p == "P0" || p == "P1" || p == "P2" || p == "P3" {
					if writeReason := commandWritesSourceInPreCodePhase(cmdLine); writeReason != "" {
						return writeJSON(stdout, map[string]any{
							"decision": "deny",
							"reason":   writeReason,
						})
					}
				}
			}
		}
		if ask, govReason := commandRequiresHumanGovernanceConfirmation(cmdLine); ask {
			return writeJSON(stdout, map[string]any{
				"decision": "force_ask",
				"reason":   govReason,
			})
		}
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}

	// Bước 2: Kiểm soát các công cụ ghi tệp theo phạm vi task và quy chiếu đường dẫn dự án con đích.
	if !writeToolNames[toolName] {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	// apply_patch (Codex) có thể chạm hoặc xóa nhiều tệp trong một lần gọi: thẩm định từng tệp (giữ cờ xóa để kích hoạt phanh xóa tệp), tệp đầu tiên không được cho qua sẽ quyết định.
	if toolName == "apply_patch" {
		if patchTargets := extractApplyPatchTargets(tc.Args); len(patchTargets) > 0 {
			for _, pt := range patchTargets {
				effTool := toolName
				if pt.Deleting {
					effTool = "delete_file"
				}
				var one bytes.Buffer
				if err := evaluateSingleWrite(st, root, payloadRoot, effTool, map[string]any{"path": pt.Path}, &one); err != nil {
					return err
				}
				if dec := decodeCoreResponse(one.Bytes()); dec["decision"] != "allow" {
					_, err := stdout.Write(one.Bytes())
					return err
				}
			}
			return writeJSON(stdout, map[string]any{"decision": "allow"})
		}
	}
	return evaluateSingleWrite(st, root, payloadRoot, toolName, tc.Args, stdout)
}

// evaluateSingleWrite chặn sửa cấu hình hook của Harness rồi chuyển tiếp sang bộ thẩm định phạm vi/rủi ro của tệp đích.
func evaluateSingleWrite(st *storage.Store, root, payloadRoot, toolName string, rawArgs map[string]any, stdout io.Writer) error {
	target := extractStringArg(rawArgs, "Path", "TargetFile", "file_path", "path", "notebook_path")
	if isHarnessHookConfigPath(target) {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   fmt.Sprintf("Hook config tamper guard: %q wires Sen into the AI harness and cannot be edited by the agent (run `sen init` to regenerate).", target),
		})
	}
	if reason := shadowSenWriteReason(root, target); reason != "" {
		return writeJSON(stdout, map[string]any{"decision": "deny", "reason": reason})
	}
	args := normalizeArgsForNestedProject(root, payloadRoot, rawArgs)
	return evaluateWriteToolDecision(st, root, toolName, args, stdout)
}

// harnessHookConfigSuffixes liệt kê các tệp cấu hình hook mà Agent không được tự sửa (tránh tự gỡ Sen khỏi Harness).
var harnessHookConfigSuffixes = []string{
	".claude/settings.json", ".claude/settings.local.json",
	".codex/hooks.json", ".codex/config.toml",
	".agents/hooks.json",
}

// isHarnessHookConfigPath nhận diện đường dẫn tới tệp cấu hình hook của Claude/Codex/Antigravity, kể cả dạng lách `./`, `//`, dấu chấm/khoảng trắng cuối và luồng NTFS `::$DATA`.
func isHarnessHookConfigPath(p string) bool {
	norm := canonicalGuardPath(p)
	if norm == "" {
		return false
	}
	for _, suf := range harnessHookConfigSuffixes {
		if norm == suf || strings.HasSuffix(norm, "/"+suf) {
			return true
		}
	}
	return false
}

// canonicalGuardPath chuẩn hóa đường dẫn để so khớp bảo vệ: chữ thường, dấu '/', bỏ luồng ADS và dấu chấm/khoảng trắng cuối thành phần (Windows bỏ qua chúng), rồi path.Clean.
func canonicalGuardPath(p string) string {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
	if norm == "" {
		return ""
	}
	parts := strings.Split(norm, "/")
	for i, comp := range parts {
		if len(comp) == 2 && comp[1] == ':' {
			continue
		}
		if idx := strings.IndexByte(comp, ':'); idx >= 0 {
			comp = comp[:idx]
		}
		if comp != "." && comp != ".." {
			comp = strings.TrimRight(comp, ". ")
		}
		parts[i] = comp
	}
	return path.Clean(strings.Join(parts, "/"))
}

// hookConfigReadOnlyBins là các lệnh chỉ đọc được phép nhắc tới tệp cấu hình hook (không gồm rg/less/more vì chúng có thể chạy chương trình phụ qua --pre hoặc lệnh !).
var hookConfigReadOnlyBins = map[string]bool{
	"get-content": true, "gc": true, "cat": true, "type": true, "head": true, "tail": true,
	"select-string": true, "findstr": true, "grep": true, "jq": true, "ls": true, "dir": true,
	"get-childitem": true, "gci": true, "test-path": true, "get-item": true,
}

// commandTamperHookConfig chặn mọi lệnh shell nhắc tới tệp cấu hình hook của Harness (theo tên thư mục + tên tệp, kể cả qua cd hay script inline), trừ lệnh thuần đọc.
func commandTamperHookConfig(cmdLine string) string {
	low := strings.ToLower(shellEscapeStripper.Replace(strings.ReplaceAll(cmdLine, "\\", "/")))
	mentions := (strings.Contains(low, ".claude") && strings.Contains(low, "settings")) ||
		(strings.Contains(low, ".codex") && (strings.Contains(low, "hooks") || strings.Contains(low, "config"))) ||
		(strings.Contains(low, ".agents") && strings.Contains(low, "hooks"))
	if !mentions || commandIsReadOnly(cmdLine) {
		return ""
	}
	return "Hook config tamper guard: shell commands touching Claude/Codex/Antigravity hook config files are blocked (read-only viewing is allowed; run `sen init` to regenerate Sen hooks)."
}

// commandIsReadOnly trả về true khi mọi đoạn lệnh đều bắt đầu bằng công cụ chỉ đọc và không có chuyển hướng ghi.
func commandIsReadOnly(cmdLine string) bool {
	if strings.Contains(cmdLine, ">") || strings.Contains(cmdLine, "$(") || strings.Contains(cmdLine, "`") {
		return false
	}
	segs := splitShellCommandSegments(cmdLine)
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		tokens := tokenizeShellSegment(seg)
		if len(tokens) == 0 || !hookConfigReadOnlyBins[normalizeBinaryBaseName(tokens[0])] {
			return false
		}
	}
	return true
}

// joinArgvArg ghép tham số lệnh dạng mảng argv (Codex) thành một dòng lệnh để phân tích.
func joinArgvArg(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if arr, ok := args[k].([]any); ok && len(arr) > 0 {
			var parts []string
			for _, v := range arr {
				if s, ok := v.(string); ok {
					parts = append(parts, s)
				}
			}
			return strings.Join(parts, " ")
		}
	}
	return ""
}

// applyPatchTarget biểu diễn một tệp bị chạm trong patch Codex cùng cờ đánh dấu thao tác xóa tệp.
type applyPatchTarget struct {
	Path     string
	Deleting bool
}

// extractApplyPatchTargets đọc danh sách tệp và cờ xóa (*** Delete File:) trong patch Codex.
func extractApplyPatchTargets(args map[string]any) []applyPatchTarget {
	// Bước 1: Lấy nội dung patch từ trường input/patch hoặc từ argv ["apply_patch", "<patch>"].
	patch := extractStringArg(args, "input", "patch")
	if patch == "" {
		patch = joinArgvArg(args, "command", "cmd")
	}
	// Bước 2: Quét từng dòng tiêu đề tệp của patch, hợp nhất cờ Deleting nếu cùng tệp xuất hiện nhiều lần.
	var out []applyPatchTarget
	idxByPath := map[string]int{}
	for _, line := range strings.Split(patch, "\n") {
		t := strings.TrimSpace(line)
		for _, prefix := range []string{"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:"} {
			if strings.HasPrefix(t, prefix) {
				p := strings.TrimSpace(strings.TrimPrefix(t, prefix))
				if p == "" {
					continue
				}
				del := prefix == "*** Delete File:"
				if idx, exists := idxByPath[p]; exists {
					if del {
						out[idx].Deleting = true
					}
				} else {
					idxByPath[p] = len(out)
					out = append(out, applyPatchTarget{Path: p, Deleting: del})
				}
			}
		}
	}
	return out
}

// extractApplyPatchPaths đọc danh sách tệp bị chạm trong patch Codex (*** Add/Update/Delete File: <path>, *** Move to: <path>).
func extractApplyPatchPaths(args map[string]any) []string {
	targets := extractApplyPatchTargets(args)
	out := make([]string, 0, len(targets))
	for _, pt := range targets {
		out = append(out, pt.Path)
	}
	return out
}

// enforcePrePushSecurityAuditGate kiểm tra cổng security-audit và toàn vẹn đĩa trên sổ cái của đúng dự án mà từng đoạn push/deploy nhắm tới (git -C, cd), kể cả khi gọi từ thư mục mẹ hay từ một dự án Sen khác.
func enforcePrePushSecurityAuditGate(st *storage.Store, root, payloadRoot, cmdLine string) (string, string) {
	isPush, target := commandIsPushOrDeploy(cmdLine)
	if !isPush {
		return "", ""
	}
	baseDir := strings.TrimSpace(payloadRoot)
	if baseDir == "" {
		baseDir = strings.TrimSpace(root)
	}
	// Bước 1: Xác định thư mục thực thi của từng đoạn push; đoạn nào mơ hồ thì đánh dấu phải kiểm thêm thư mục hiện tại.
	dirs, unresolved := resolvePushTargetDirs(cmdLine, baseDir)
	if len(dirs) == 0 {
		unresolved = true
	}
	// Bước 2: Mỗi dự án Sen đích khác dự án hiện tại phải tự đạt cổng trên sổ cái của chính nó; đích không phải dự án Sen hoặc dùng tệp gitdir thì vẫn kiểm thư mục hiện tại.
	for _, d := range dirs {
		pr, ok := resolvePushProjectRoot(d, baseDir)
		if !ok {
			unresolved = true
			continue
		}
		if st != nil && sameProjectRoot(pr, root) {
			unresolved = true
			continue
		}
		if gitDirIsRedirectFile(pr) {
			unresolved = true
		}
		if dec, reason := prePushLedgerCheck(pr, target); dec != "" {
			return dec, reason
		}
	}
	if !unresolved {
		return "", ""
	}
	// Bước 3: Đoạn mơ hồ hoặc push ngay tại chỗ -> áp cổng cho dự án hiện tại; thư mục mẹ đa dự án thì hỏi người dùng.
	if st != nil {
		return prePushStoreCheck(st, root, target)
	}
	if baseDir != "" && workspace.IsUmbrellaMultiProjectDir(baseDir) {
		return "force_ask", fmt.Sprintf("SEN-STD-SEC-001 Umbrella Push/Deploy Gate: xác nhận người dùng trước khi chạy `%s` từ thư mục mẹ đa dự án.", target)
	}
	return "", ""
}

// checkStorePrePushSecurityAudit xác minh toàn vẹn workspace trên đĩa và biên bản security-audit mới nhất cho một sổ cái dự án cụ thể.
func checkStorePrePushSecurityAudit(st *storage.Store, root, target string) (string, string) {
	if !security.IsCodeDomainProfile(resolveClosureDomainProfile(root)) {
		return "", ""
	}
	if err := workspace.CheckIntegrity(st, root, "", nil); err != nil {
		return "deny", fmt.Sprintf("SEN-STD-SEC-001 Pre-Push/Deploy Security Audit Gate: chặn `%s` vì có thay đổi chưa được kiểm chứng trên đĩa (%v). Hãy `sen begin` -> `sen verify` -> `security-audit` trước khi push/deploy.", target, err)
	}
	if ok, detail := security.HasFreshSecurityAudit(st); !ok {
		return "deny", fmt.Sprintf("SEN-STD-SEC-001 Pre-Push/Deploy Security Audit Gate: chặn `%s` vì chưa đạt `security-audit` cho trạng thái mã nguồn mới nhất (%s).", target, detail)
	}
	return "", ""
}

// findOpenTask trả về con trỏ tới task đang ở trạng thái OPEN (nếu có).
func findOpenTask(st *storage.Store) *storage.Task {
	tasks, err := st.ListTasks()
	if err != nil {
		return nil
	}
	for i := range tasks {
		if tasks[i].Status == "OPEN" {
			return &tasks[i]
		}
	}
	return nil
}

// extractStringArg trích xuất giá trị chuỗi không rỗng đầu tiên khớp với danh sách tên khóa ứng viên.
func extractStringArg(args map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := args[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

// writeJSON mã hóa đối tượng phản hồi thành một dòng JSON thuần túy trên luồng stdout.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
