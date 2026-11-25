// Tệp agy_hooks.go thực thi giao thức JSON stdin/stdout cho 4 sự kiện vòng đời của Antigravity (SessionStart, PreInvocation, PreToolUse, Stop).
package bridge

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/redact"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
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

	normalizeHookPayload(&p)
	event := strings.TrimSpace(p.HookEventName)
	if event == "" {
		event = strings.TrimSpace(fallbackEvent)
	}

	effStore, effRoot, payloadRoot, cleanup := resolveHookWorkspace(st, root, p)
	defer cleanup()

	switch event {
	case "SessionStart":
		return handleSessionStart(effStore, effRoot, stdout)
	case "PreInvocation":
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
		if prompt != "" && ssds.DetectSoftwareIntent(root, prompt).IsSoftwareRequest {
			guide := fmt.Sprintf(
				"[SSDS Multi-Project Isolation] %q is an umbrella workspace containing independent child projects. Do NOT initialize `.sen/state.db` at the umbrella root; target the specific child project directory (`sen --project <subdir> sdlc classify` or edit files inside `<subdir>/`).\n%s",
				root, BuildNarrationLanguageDirective(lang),
			)
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": guide}},
				},
			})
		}
		if prompt != "" || (p.InvocationNum > 1 && p.InvocationNum%narrationRefreshInterval == 0) {
			return writeJSON(stdout, map[string]any{
				"injectSteps": []map[string]any{
					{"systemMessage": map[string]any{"systemMessage": BuildNarrationLanguageDirective(lang)}},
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

	// 3. Lưu câu nhắc mới nhất, kích hoạt --express nếu có ủy quyền và bơm nhắc định kỳ mỗi 6 lượt tool-call chống lãng quên.
	prevPrompt := savePromptIfChanged(root, prompt)
	expressAuthorized := prompt != "" && ContainsExpressPhrase(prompt)
	if expressAuthorized && root != "" {
		_ = WriteSignedRuntimeConfig(root, true, "")
	}
	if p.InvocationNum > 1 && (prompt == "" || prompt == prevPrompt) {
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
	if prompt != "" {
		msg += "Note: Verbatim prompt saved to .sen/last_prompt.txt (`sen intake --req \"...\"` auto-loads quote if --quote is omitted)."
		if expressAuthorized {
			msg += "\nExpress Authorization Detected: User delegated autonomous execution — pass `--express` on `sen intake` and `sen begin` (still brakes on file deletions or critical .env/auth/payment/schema paths)."
		}
	}
	msg += "\n" + BuildNarrationLanguageDirective(lang)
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

	if shellToolNames[toolName] {
		cmdLine := extractStringArg(tc.Args, "CommandLine", "command", "cmd", "script")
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

	if !writeToolNames[toolName] {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	args := normalizeArgsForNestedProject(root, payloadRoot, tc.Args)
	return evaluateWriteToolDecision(st, root, toolName, args, stdout)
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
