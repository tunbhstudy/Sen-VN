// Tệp review_fixes_20261218_test.go kiểm thử đối kháng các bản vá bảo mật (NotebookEdit, apply_patch Delete, tệp bí mật), giảm spam force_ask trên WF_FAST và chỉ thị giải thích trong lúc làm.
package bridge_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// openWFFastTestStore khởi tạo thư mục dự án tạm ở chế độ WF_FAST kèm 1 task OPEN và danh sách tệp phạm vi chỉ định.
func openWFFastTestStore(t *testing.T, scopeFiles []string) (string, *storage.Store) {
	t.Helper()
	root := t.TempDir()
	for _, f := range scopeFiles {
		full := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("initial\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st, err := storage.Open(filepath.Join(root, ".sen", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := workspace.CaptureBaseline(st, root); err != nil {
		t.Fatal(err)
	}
	det := ssds.DetectionResult{IsSoftwareRequest: true, Category: "GREENFIELD", SuggestedWorkflow: "WF_FAST"}
	if _, _, err := ssds.BootstrapProject(st, root, "demo", ssds.BundledLatestVersion, det); err != nil {
		t.Fatal(err)
	}
	if err := workspace.BeginTaskSnapshotWithFlags(st, root, "T1", scopeFiles, false, false); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTask(storage.Task{
		ID: "T1", ReqIDs: []string{"R1"}, Title: "test", Kind: "FEATURE",
		RiskAuto: "LARGE", ScopeFiles: scopeFiles, Status: "OPEN", PhaseID: "P5",
	}); err != nil {
		t.Fatal(err)
	}
	return root, st
}

// runPreToolUse gọi HandleAntigravityHook cho một payload PreToolUse và trả về map quyết định.
func runPreToolUse(t *testing.T, st *storage.Store, root string, payload map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := bridge.HandleAntigravityHook(st, root, bytes.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid hook JSON %q: %v", out.String(), err)
	}
	return resp
}

// TestNotebookEditPathCannotBypassWriteFirewall xác minh NotebookEdit dùng khóa notebook_path không thể lách tường lửa .sen/ hoặc phạm vi scope_files.
func TestNotebookEditPathCannotBypassWriteFirewall(t *testing.T) {
	root, st := openWFFastTestStore(t, []string{"main.go"})

	// 1. Ghi vào .sen/state.db qua NotebookEdit phải bị deny.
	respSen := runPreToolUse(t, st, root, map[string]any{
		"hookEventName": "PreToolUse",
		"toolName":      "NotebookEdit",
		"toolInput":     map[string]any{"notebook_path": filepath.Join(root, ".sen", "state.db")},
	})
	if respSen["decision"] != "deny" {
		t.Fatalf("expected NotebookEdit to .sen/state.db denied, got: %+v", respSen)
	}

	// 2. Ghi tệp ngoài phạm vi qua NotebookEdit phải bị deny.
	respOut := runPreToolUse(t, st, root, map[string]any{
		"hookEventName": "PreToolUse",
		"toolName":      "NotebookEdit",
		"toolInput":     map[string]any{"notebook_path": filepath.Join(root, "outside.ipynb")},
	})
	if respOut["decision"] != "deny" {
		t.Fatalf("expected out-of-scope NotebookEdit denied, got: %+v", respOut)
	}
}

// TestApplyPatchDeleteTriggersDestructiveBrake xác minh *** Delete File: trong apply_patch Codex kích hoạt phanh xóa tệp (force_ask) thay vì lọt allow.
func TestApplyPatchDeleteTriggersDestructiveBrake(t *testing.T) {
	root, st := openWFFastTestStore(t, []string{"main.go"})
	resp := runPreToolUse(t, st, root, map[string]any{
		"hookEventName": "PreToolUse",
		"toolName":      "apply_patch",
		"toolInput":     map[string]any{"input": "*** Begin Patch\n*** Delete File: main.go\n*** End Patch\n"},
	})
	if resp["decision"] != "force_ask" {
		t.Fatalf("expected apply_patch Delete File to trigger force_ask destructive brake, got: %+v", resp)
	}
}

// TestWFFastAllowsRoutineDevManifestsAndEnvExampleWhileGuardingSecrets xác minh WF_FAST miễn force_ask cho manifest/config thường nhật và .env.example nhưng vẫn khóa chặt bí mật thật (.npmrc, .dev.vars, credentials.json).
func TestWFFastAllowsRoutineDevManifestsAndEnvExampleWhileGuardingSecrets(t *testing.T) {
	files := []string{
		"package.json", "go.mod", "vite.config.ts", "tsconfig.json", "tailwind.config.js",
		".env.example", ".npmrc", ".dev.vars", "credentials.json", "auth.go",
	}
	root, st := openWFFastTestStore(t, files)

	// Nhóm 1: Manifest/config thường nhật và .env.example được allow ngay trong WF_FAST (0 popup spam).
	for _, f := range []string{"package.json", "go.mod", "vite.config.ts", "tsconfig.json", "tailwind.config.js", ".env.example"} {
		resp := runPreToolUse(t, st, root, map[string]any{
			"hookEventName": "PreToolUse",
			"toolCall":      map[string]any{"name": "edit_file", "args": map[string]any{"Path": f}},
		})
		if resp["decision"] != "allow" {
			t.Fatalf("expected routine file %q allowed in WF_FAST, got: %+v", f, resp)
		}
	}

	// Nhóm 2: Tệp bí mật thật (.npmrc, .dev.vars, credentials.json) và tệp auth.go vẫn phải kích hoạt force_ask.
	for _, f := range []string{".npmrc", ".dev.vars", "credentials.json", "auth.go"} {
		resp := runPreToolUse(t, st, root, map[string]any{
			"hookEventName": "PreToolUse",
			"toolCall":      map[string]any{"name": "edit_file", "args": map[string]any{"Path": f}},
		})
		if resp["decision"] != "force_ask" {
			t.Fatalf("expected sensitive/secret file %q gated by force_ask, got: %+v", f, resp)
		}
	}
}

// TestExpressTriggerPhrasesExpandedAndNegationSafe xác minh các cụm ủy quyền mới (tiếng Việt/Anh) và chống nhận nhầm khi có từ phủ định.
func TestExpressTriggerPhrasesExpandedAndNegationSafe(t *testing.T) {
	positives := []string{
		"Đừng xin quyền gì cả, tôi cho bạn tất cả quyền.",
		"Cứ tự làm hết đi nhé",
		"Tôi giao toàn quyền cho bạn",
		"Không cần hỏi đâu, làm đi",
		"Go ahead and finish everything",
	}
	for _, p := range positives {
		if !bridge.ContainsExpressPhrase(p) {
			t.Errorf("expected ContainsExpressPhrase(%q) = true", p)
		}
	}
	negatives := []string{
		"Đừng tự làm hết, hãy hỏi tôi trước",
		"Không giao toàn quyền nhé",
		"Do not go ahead yet",
	}
	for _, n := range negatives {
		if bridge.ContainsExpressPhrase(n) {
			t.Errorf("expected ContainsExpressPhrase(%q) = false", n)
		}
	}
}

// TestBuildNarrationDirectiveIncludesInFlightRule xác minh chỉ thị ngôn ngữ/giải thích có quy tắc giải thích TRONG LÚC LÀM (trước khi gọi tool) cho cả vi, en và auto.
func TestBuildNarrationDirectiveIncludesInFlightRule(t *testing.T) {
	vi := bridge.BuildNarrationLanguageDirective("vi")
	if !strings.Contains(vi, "TRONG LÚC LÀM") || !strings.Contains(vi, "trước mỗi đợt gọi tool") {
		t.Fatalf("expected Vietnamese directive to mandate in-flight narration before tool calls, got: %s", vi)
	}
	en := bridge.BuildNarrationLanguageDirective("en")
	if !strings.Contains(en, "Narrate IN-FLIGHT") || !strings.Contains(en, "BEFORE calling the tools") {
		t.Fatalf("expected English directive to mandate in-flight narration before tool calls, got: %s", en)
	}
	auto := bridge.BuildNarrationLanguageDirective("auto")
	if !strings.Contains(auto, "Narrate IN-FLIGHT") {
		t.Fatalf("expected auto directive to mandate in-flight narration, got: %s", auto)
	}
}
