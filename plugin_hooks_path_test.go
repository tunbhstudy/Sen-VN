// Tệp plugin_hooks_path_test.go kiểm thử hooks.json của plugin Antigravity chỉ gọi `sen` trên PATH, không bao giờ gọi đường dẫn tương đối như ./bin/sen.
package senmvp_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/bridge"
)

// normalizeJSON đưa một giá trị bất kỳ về dạng map/slice chuẩn của encoding/json để so sánh sâu.
func normalizeJSON(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// collectHookCommands gom mọi chuỗi "command" lồng trong cấu trúc hook.
func collectHookCommands(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && k == "command" {
				*out = append(*out, s)
				continue
			}
			collectHookCommands(val, out)
		}
	case []any:
		for _, val := range x {
			collectHookCommands(val, out)
		}
	}
}

// TestPluginHooksCallSenOnPathNeverRelativePath kiểm tra hooks.json của plugin khớp đúng mẫu `sen init --agy-hooks`
// và không lệnh nào chứa đường dẫn: nếu Antigravity chạy hook trong thư mục workspace, một bin/sen do repo lạ thả vào
// sẽ không bao giờ được thực thi.
func TestPluginHooksCallSenOnPathNeverRelativePath(t *testing.T) {
	raw, err := os.ReadFile("hooks.json")
	if err != nil {
		t.Fatalf("read hooks.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid hooks.json: %v", err)
	}
	got, ok := doc["sen-vn"]
	if !ok || len(doc) != 1 {
		t.Fatalf("hooks.json must contain exactly the sen-vn key, got keys %v", reflect.ValueOf(doc).MapKeys())
	}

	// Bước 1: Khớp tuyệt đối với mẫu dùng chung của sen init (cùng sự kiện, cùng matcher, cùng lệnh).
	want := normalizeJSON(t, bridge.RenderAntigravityHooksMap())
	if !reflect.DeepEqual(normalizeJSON(t, got), want) {
		t.Fatalf("hooks.json sen-vn block must equal the sen init Antigravity template\n got: %s\nwant: %v", raw, want)
	}

	// Bước 2: Chặn thêm lần nữa ở mức chuỗi để thông báo lỗi rõ ràng nếu mẫu chung bị đổi sang đường dẫn.
	var cmds []string
	collectHookCommands(got, &cmds)
	if len(cmds) != 4 {
		t.Fatalf("expected 4 hook commands, got %d: %v", len(cmds), cmds)
	}
	for _, c := range cmds {
		if !strings.HasPrefix(c, "sen brief --hook ") || strings.ContainsAny(c, `/\"'`) {
			t.Errorf("hook command must be bare `sen brief --hook <event>` with no path or quoting, got %q", c)
		}
	}
}
