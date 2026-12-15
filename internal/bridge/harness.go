// Tệp harness.go là lớp chuyển đổi giao thức hook đa Harness: lõi Sen ra quyết định theo từ vựng Antigravity (allow/deny/force_ask/continue/injectSteps), lớp này dịch sang schema Claude Code / Codex (hookSpecificOutput, permissionDecision, decision=block).
package bridge

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// Các định danh Harness được Sen hỗ trợ.
const (
	HarnessAuto   = "auto"
	HarnessAgy    = "agy"
	HarnessClaude = "claude"
	HarnessCodex  = "codex"
)

// NormalizeHarness chuẩn hóa tên Harness do người dùng/CLI truyền vào (chấp nhận bí danh antigravity, claude-code, openai-codex).
func NormalizeHarness(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return HarnessAuto
	case "agy", "antigravity", "gemini":
		return HarnessAgy
	case "claude", "claude-code", "claudecode":
		return HarnessClaude
	case "codex", "openai-codex":
		return HarnessCodex
	default:
		return HarnessAuto
	}
}

// harnessProbe đọc các trường đặc trưng để nhận diện Harness và ngữ cảnh dịch phản hồi.
type harnessProbe struct {
	HookEventName    string         `json:"hookEventName"`
	HookEventNameAlt string         `json:"hook_event_name"`
	SessionID        string         `json:"session_id"`
	TranscriptPath   string         `json:"transcript_path"`
	StopHookActive   bool           `json:"stop_hook_active"`
	ToolName         string         `json:"toolName"`
	ToolNameAlt      string         `json:"tool_name"`
	ToolCall         *hookToolCall  `json:"toolCall"`
	ToolInput        map[string]any `json:"tool_input"`
}

// DetectHarness xác định Harness theo thứ tự: cờ CLI tường minh -> biến môi trường SEN_HARNESS -> dấu hiệu payload (snake_case + session_id/transcript_path là Claude/Codex) -> mặc định Antigravity.
func DetectHarness(explicit string, raw []byte) string {
	if h := NormalizeHarness(explicit); h != HarnessAuto {
		return h
	}
	if h := NormalizeHarness(os.Getenv("SEN_HARNESS")); h != HarnessAuto {
		return h
	}
	var p harnessProbe
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &p) == nil {
		if strings.TrimSpace(p.HookEventName) == "" && (p.SessionID != "" || p.TranscriptPath != "" || strings.TrimSpace(p.HookEventNameAlt) != "") {
			return HarnessClaude
		}
	}
	return HarnessAgy
}

// IsClaudeCompatibleHarness trả về true cho các Harness dùng schema hook kiểu Claude Code (Claude, Codex).
func IsClaudeCompatibleHarness(h string) bool {
	return h == HarnessClaude || h == HarnessCodex
}

// HookContext gom ngữ cảnh cần thiết để dịch phản hồi lõi sang schema Harness đích.
type HookContext struct {
	Harness        string
	Event          string
	ToolName       string
	StopHookActive bool
}

// BuildHookContext trích xuất sự kiện, tên công cụ và cờ stop_hook_active từ payload thô.
func BuildHookContext(harness, fallbackEvent string, raw []byte) HookContext {
	ctx := HookContext{Harness: harness, Event: strings.TrimSpace(fallbackEvent)}
	var p harnessProbe
	if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &p) == nil {
		if ev := strings.TrimSpace(p.HookEventName); ev != "" {
			ctx.Event = ev
		} else if ev := strings.TrimSpace(p.HookEventNameAlt); ev != "" {
			ctx.Event = ev
		}
		ctx.ToolName = strings.TrimSpace(p.ToolName)
		if ctx.ToolName == "" {
			ctx.ToolName = strings.TrimSpace(p.ToolNameAlt)
		}
		if ctx.ToolName == "" && p.ToolCall != nil {
			ctx.ToolName = strings.TrimSpace(p.ToolCall.Name)
		}
		ctx.StopHookActive = p.StopHookActive
	}
	return ctx
}

// HandleHarnessHook là điểm vào hook đa Harness: chạy lõi quyết định Sen, áp chính sách tự hành rồi dịch phản hồi sang schema của Harness đích.
func HandleHarnessHook(st *storage.Store, root, fallbackEvent, harness string, raw []byte, stdout io.Writer) error {
	h := DetectHarness(harness, raw)
	ctx := BuildHookContext(h, fallbackEvent, raw)
	var core bytes.Buffer
	if err := HandleAntigravityHookWithEvent(st, root, fallbackEvent, bytes.NewReader(raw), &core); err != nil {
		return err
	}
	resp := decodeCoreResponse(core.Bytes())
	resp = applyHookPolicy(st, root, ctx, raw, resp)
	return writeJSON(stdout, TranslateHookResponse(ctx, resp))
}

// applyHookPolicy là điểm cắm chính sách tự hành (autonomy) giữa lõi quyết định và lớp dịch; mặc định giữ nguyên phản hồi.
var applyHookPolicy = func(st *storage.Store, root string, ctx HookContext, raw []byte, resp map[string]any) map[string]any {
	return resp
}

// decodeCoreResponse giải mã một dòng JSON phản hồi lõi thành map (rỗng nếu lỗi).
func decodeCoreResponse(b []byte) map[string]any {
	out := map[string]any{}
	_ = json.Unmarshal(bytes.TrimSpace(b), &out)
	return out
}

// collectInjectedText gom toàn bộ systemMessage trong injectSteps thành một khối văn bản ngữ cảnh.
func collectInjectedText(resp map[string]any) string {
	// Bước 1: Lấy danh sách injectSteps; phản hồi không có bước bơm ngữ cảnh thì trả chuỗi rỗng.
	steps, ok := resp["injectSteps"].([]any)
	if !ok {
		return ""
	}
	// Bước 2: Chấp nhận cả dạng lồng {systemMessage:{systemMessage}} lẫn dạng phẳng {systemMessage:string}.
	var parts []string
	for _, s := range steps {
		step, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if sm, ok := step["systemMessage"].(map[string]any); ok {
			if txt, ok := sm["systemMessage"].(string); ok && strings.TrimSpace(txt) != "" {
				parts = append(parts, txt)
			}
		} else if txt, ok := step["systemMessage"].(string); ok && strings.TrimSpace(txt) != "" {
			parts = append(parts, txt)
		}
	}
	return strings.Join(parts, "\n")
}

// TranslateHookResponse dịch phản hồi lõi Sen sang schema Harness đích; Antigravity giữ nguyên, Claude/Codex dùng hookSpecificOutput/decision=block.
func TranslateHookResponse(ctx HookContext, resp map[string]any) map[string]any {
	if !IsClaudeCompatibleHarness(ctx.Harness) {
		// Antigravity không hiểu khóa nội bộ sen_affirm -> lược bỏ trước khi trả về.
		delete(resp, "sen_affirm")
		return resp
	}
	decision, _ := resp["decision"].(string)
	reason, _ := resp["reason"].(string)
	affirm, _ := resp["sen_affirm"].(bool)

	switch ctx.Event {
	case "SessionStart", "PreInvocation", "UserPromptSubmit":
		text := collectInjectedText(resp)
		if text == "" {
			return map[string]any{}
		}
		ev := ctx.Event
		if ev == "PreInvocation" {
			ev = "UserPromptSubmit"
		}
		return map[string]any{
			"hookSpecificOutput": map[string]any{"hookEventName": ev, "additionalContext": text},
		}
	case "PreToolUse":
		var perm string
		switch decision {
		case "deny":
			perm = "deny"
		case "force_ask":
			perm = "ask"
		case "allow":
			// Chỉ khẳng định "allow" (bỏ qua hộp thoại quyền của Harness) khi Sen đã chủ động thẩm định thao tác; ngược lại để Harness tự áp quyền của nó.
			if affirm {
				perm = "allow"
			}
		}
		if perm == "" {
			return map[string]any{}
		}
		out := map[string]any{"hookEventName": "PreToolUse", "permissionDecision": perm}
		if strings.TrimSpace(reason) != "" {
			out["permissionDecisionReason"] = reason
		}
		return map[string]any{"hookSpecificOutput": out}
	case "Stop", "SubagentStop":
		// Tôn trọng stop_hook_active: đã bị chặn dừng một lần trong lượt này thì cho dừng để tránh vòng lặp vô hạn.
		if decision == "continue" && !ctx.StopHookActive {
			return map[string]any{"decision": "block", "reason": reason}
		}
		return map[string]any{}
	default:
		return map[string]any{}
	}
}

// AllowResponseFor trả về phản hồi "cho qua" đúng schema Harness cho đường tắt fast-path (công cụ chỉ đọc).
func AllowResponseFor(harness string) map[string]any {
	if IsClaudeCompatibleHarness(harness) {
		return map[string]any{}
	}
	return map[string]any{"decision": "allow"}
}
