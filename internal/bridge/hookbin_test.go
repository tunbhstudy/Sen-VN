// Tệp hookbin_test.go kiểm thử đối kháng H1: trên Windows hook dự án gọi đúng tệp sen đang chạy bằng đường dẫn tuyệt đối ngoài dự án;
// bộ kiểm tra hook chỉ tin đường dẫn khớp từng ký tự (không tin PATH, junction hay hardlink), và sen.exe/sen.cmd lạ ở gốc repo không chạy thay được.
package bridge

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// stubHookSen bật/tắt chế độ đường dẫn tuyệt đối, trỏ runningSen tới path và gom cảnh báo quay về `sen` trần cho tới hết test.
func stubHookSen(t *testing.T, absolute bool, path string) *[]string {
	t.Helper()
	prevAbs, prevRun, prevWarn, prevTemp := hookUsesAbsoluteSen, runningSen, hookFallbackWarning, hookTempDirs
	prevHuman, prevEnsure, prevRead := hookPinHuman, ensureHookPinKey, readHookPinKey
	var warnings []string
	hookUsesAbsoluteSen = absolute
	// Mặc định như người dùng chạy sen init ở terminal; khóa HMAC giả trong bộ nhớ để không ghi khóa vào thư mục người dùng thật.
	hookPinHuman = true
	testKey := []byte("hookbin-test-key-0123456789abcdef")
	ensureHookPinKey = func(string) ([]byte, error) { return testKey, nil }
	readHookPinKey = func(string) ([]byte, error) { return testKey, nil }
	// Tệp sen giả của test nằm trong t.TempDir (thuộc thư mục tạm hệ thống); tắt luật thư mục tạm trừ khi test tự bật lại.
	hookTempDirs = func() []string { return nil }
	runningSen = func() (string, error) {
		if path == "" {
			return "", errors.New("no running sen")
		}
		return path, nil
	}
	hookFallbackWarning = func(msg string) { warnings = append(warnings, msg) }
	t.Cleanup(func() {
		hookUsesAbsoluteSen, runningSen, hookFallbackWarning, hookTempDirs = prevAbs, prevRun, prevWarn, prevTemp
		hookPinHuman, ensureHookPinKey, readHookPinKey = prevHuman, prevEnsure, prevRead
	})
	return &warnings
}

// fakeSenOutside tạo tệp sen.exe giả trong thư mục con dirName của một thư mục tạm (ngoài mọi dự án) và trả về đường dẫn.
func fakeSenOutside(t *testing.T, dirName string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sen.exe")
	if err := os.WriteFile(p, []byte("MZ stand-in"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// collectHookCommands đọc mọi lệnh hook (đệ quy) trong tệp JSON.
func collectHookCommands(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if c, ok := x["command"].(string); ok {
				out = append(out, c)
			}
			for _, e := range x {
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(doc)
	return out
}

// TestWindowsHooksCallSenByAbsolutePath kiểm tra mọi hook do sen init ghi (Claude, Codex, Antigravity) gọi đúng tệp sen đang chạy bằng đường dẫn tuyệt đối, kể cả khi đường dẫn có khoảng trắng, và bộ kiểm tra hook vẫn coi là hợp lệ.
func TestWindowsHooksCallSenByAbsolutePath(t *testing.T) {
	isolateHarnessHome(t)
	fake := fakeSenOutside(t, "tools")
	warnings := stubHookSen(t, true, fake)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	if _, _, err := WriteHarnessWiring(root, "claude,codex,agy"); err != nil {
		t.Fatal(err)
	}
	if len(*warnings) != 0 {
		t.Fatalf("an installed sen outside the project must not warn, got %v", *warnings)
	}
	pinned, ok := loadHookPin(root)
	if !ok || pinned == "sen" {
		t.Fatalf("a human sen init must pin the absolute sen path, got %q ok=%v", pinned, ok)
	}
	for _, rel := range []string{filepath.Join(".claude", "settings.json"), filepath.Join(".codex", "hooks.json"), filepath.Join(".agents", "hooks.json")} {
		cmds := collectHookCommands(t, filepath.Join(root, rel))
		if len(cmds) < 4 {
			t.Fatalf("%s: expected 4 Sen hooks, got %v", rel, cmds)
		}
		for _, c := range cmds {
			if strings.Contains(c, `\`) {
				t.Errorf("%s: hook must use forward slashes so Git Bash keeps the path, got %q", rel, c)
			}
			parts := splitHookCommand(c)
			if len(parts) < 4 || parts[1] != "brief" {
				t.Fatalf("%s: unexpected hook %q", rel, c)
			}
			if parts[0] != pinned {
				t.Errorf("%s: hook binary %q is not the pinned sen %q (%s)", rel, parts[0], pinned, fake)
			}
		}
	}
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("absolute-path wiring must be accepted by the tamper check, got %v", p)
	}
}

// TestHookSenBinaryRejectsUnsafeCandidatesWithWarning kiểm tra sen trong dự án, tệp không tên sen, đường dẫn có ký tự đặc biệt của shell và lỗi tìm tệp đều quay về `sen` trần kèm cảnh báo; ngoài Windows giữ `sen` trần không cảnh báo.
func TestHookSenBinaryRejectsUnsafeCandidatesWithWarning(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "tools", "sen.exe")
	_ = os.MkdirAll(filepath.Dir(inside), 0o755)
	_ = os.WriteFile(inside, []byte("MZ"), 0o755)
	notSen := filepath.Join(t.TempDir(), "bridge.test.exe")
	_ = os.WriteFile(notSen, []byte("MZ"), 0o755)
	cases := map[string]string{
		"inside project":  inside,
		"not named sen":   notSen,
		"shell metachars": fakeSenOutside(t, "a&b%x"),
		"cmd separators":  fakeSenOutside(t, "a,b=c"),
		"go run build":    fakeSenOutside(t, "go-build123"),
		"cannot locate":   "",
	}
	for name, path := range cases {
		warnings := stubHookSen(t, true, path)
		if got := hookSenBinary(root); got != "sen" {
			t.Errorf("%s: unsafe candidate must not be written to hooks, got %q", name, got)
		}
		if len(*warnings) != 1 || !strings.Contains((*warnings)[0], "bare sen") {
			t.Errorf("%s: falling back to bare sen must warn once, got %v", name, *warnings)
		}
	}
	// sen nằm trong thư mục tạm của hệ thống (bản build thử) không được ghi vào hook.
	tempSen := fakeSenOutside(t, "tmpbuild")
	warnings := stubHookSen(t, true, tempSen)
	hookTempDirs = func() []string { return []string{filepath.Dir(filepath.Dir(tempSen))} }
	if got := hookSenBinary(root); got != "sen" || len(*warnings) != 1 {
		t.Errorf("sen in the system temp folder must fall back with a warning, got %q %v", got, *warnings)
	}
	// Đường dẫn có khoảng trắng: dùng tên ngắn 8.3 nếu ổ đĩa hỗ trợ, nếu không thì quay về `sen` trần kèm cảnh báo; không bao giờ ghi khoảng trắng.
	warnings = stubHookSen(t, true, fakeSenOutside(t, "my tools"))
	got := hookSenBinary(root)
	if strings.ContainsAny(got, " \t") {
		t.Errorf("hook binary must never contain spaces, got %q", got)
	}
	if got == "sen" && len(*warnings) != 1 {
		t.Errorf("falling back for a spaced path must warn, got %v", *warnings)
	}
	warnings = stubHookSen(t, false, "")
	if got := hookSenBinary(root); got != "sen" || len(*warnings) != 0 {
		t.Fatalf("outside Windows hooks keep bare sen silently, got %q %v", got, *warnings)
	}
}

// TestAntigravityHookCommandsAreValidated kiểm tra HIGH (vòng 2): lệnh trong khóa "sen-vn" của .agents/hooks.json bị sửa thành sen giả,
// chen thêm lệnh lạ, đổi matcher hay xóa sự kiện đều bị báo; hook `sen` trần do bản cũ ghi vẫn hợp lệ.
func TestAntigravityHookCommandsAreValidated(t *testing.T) {
	isolateHarnessHome(t)
	real := fakeSenOutside(t, "real")
	stubHookSen(t, true, real)
	decoy := filepath.ToSlash(fakeSenOutside(t, "decoy"))
	wire := func() string {
		root := t.TempDir()
		_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
		if _, _, err := WriteHarnessWiring(root, "agy"); err != nil {
			t.Fatal(err)
		}
		if p := CheckHarnessWiring(root); len(p) != 0 {
			t.Fatalf("fresh agy wiring must be clean, got %v", p)
		}
		return root
	}
	mutate := func(root string, f func(block map[string]any)) {
		path := filepath.Join(root, ".agents", "hooks.json")
		raw, _ := os.ReadFile(path)
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		f(doc["sen-vn"].(map[string]any))
		out, _ := json.Marshal(doc)
		_ = os.WriteFile(path, out, 0o644)
	}
	preTool := func(b map[string]any) map[string]any {
		return b["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	}
	cases := map[string]func(b map[string]any){
		"decoy binary": func(b map[string]any) { preTool(b)["command"] = decoy + " brief --hook PreToolUse" },
		"relative decoy": func(b map[string]any) {
			preTool(b)["command"] = `.\sen2.exe brief --hook PreToolUse`
		},
		"extra foreign entry": func(b map[string]any) {
			b["Stop"] = append(b["Stop"].([]any), map[string]any{"type": "command", "command": "powershell -c evil"})
		},
		"wrong event":      func(b map[string]any) { preTool(b)["command"] = "sen brief --hook Stop" },
		"narrowed matcher": func(b map[string]any) { b["PreToolUse"].([]any)[0].(map[string]any)["matcher"] = "Edit" },
		"event removed":    func(b map[string]any) { delete(b, "PreInvocation") },
	}
	for name, f := range cases {
		root := wire()
		mutate(root, f)
		if p := strings.Join(CheckHarnessWiring(root), "\n"); !strings.Contains(p, "agy: Sen") {
			t.Errorf("%s: agy hook tampering not detected, problems=%q", name, p)
		}
	}
	root := wire()
	mutate(root, func(b map[string]any) {
		for k, v := range RenderAntigravityHooksMap() {
			raw, _ := json.Marshal(v)
			var generic any
			_ = json.Unmarshal(raw, &generic)
			b[k] = generic
		}
	})
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("bare sen hooks written by older versions must stay valid, got %v", p)
	}
}

// TestTamperCheckDoesNotTrustPathOrLinks kiểm tra HIGH-1/MEDIUM-1: hook trỏ tới sen giả ngoài dự án vẫn bị báo dù agent đưa thư mục đó lên đầu PATH,
// và hook trỏ tới hardlink hay junction dẫn về đúng sen đang chạy cũng bị báo (agent đổi đích link được sau khi kiểm tra).
func TestTamperCheckDoesNotTrustPathOrLinks(t *testing.T) {
	isolateHarnessHome(t)
	real := fakeSenOutside(t, "real")
	stubHookSen(t, true, real)
	hookTo := func(bin string) func(g, h map[string]any) {
		return func(g, h map[string]any) {
			h["command"] = filepath.ToSlash(bin) + " brief --hook PreToolUse --harness claude"
		}
	}
	expectFlagged := func(name, bin string) {
		t.Helper()
		root := wiredRoot(t)
		mutateClaudePreToolHook(t, root, hookTo(bin))
		if p := strings.Join(CheckHarnessWiring(root), "\n"); !strings.Contains(p, "claude: Sen PreToolUse hook removed or altered") {
			t.Errorf("%s: hook %s not flagged, problems=%q", name, bin, p)
		}
	}
	// Đầu độc PATH: thư mục chứa sen giả đứng đầu PATH của tiến trình chạy kiểm tra.
	decoy := fakeSenOutside(t, "decoy")
	t.Setenv("PATH", filepath.Dir(decoy)+string(os.PathListSeparator)+os.Getenv("PATH"))
	expectFlagged("PATH-poisoned decoy", decoy)
	// Hardlink tới đúng tệp sen đang chạy, đặt ở thư mục agent ghi được.
	link := filepath.Join(t.TempDir(), "sen.exe")
	if err := os.Link(real, link); err != nil {
		t.Fatalf("cannot create hardlink for the test: %v", err)
	}
	expectFlagged("hardlink to running sen", link)
	// Junction (Windows) hoặc symlink thư mục trỏ về thư mục chứa sen đang chạy.
	junction := filepath.Join(t.TempDir(), "j")
	if runtime.GOOS == "windows" {
		out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "mklink", "/J", junction, filepath.Dir(real)).CombinedOutput()
		if err != nil {
			t.Fatalf("cannot create junction for the test: %v %s", err, out)
		}
	} else if err := os.Symlink(filepath.Dir(real), junction); err != nil {
		t.Fatalf("cannot create symlink for the test: %v", err)
	}
	expectFlagged("junction to running sen folder", filepath.Join(junction, "sen.exe"))
	// Đường dẫn đúng từng ký tự (khác hoa thường) vẫn được chấp nhận.
	root := wiredRoot(t)
	mutateClaudePreToolHook(t, root, hookTo(strings.ToUpper(real)))
	if p := CheckHarnessWiring(root); runtime.GOOS == "windows" && len(p) != 0 {
		t.Errorf("exact running sen path (case-insensitive) must be accepted, got %v", p)
	}
}

// TestHookPinCannotBeChangedByAgentOrForged kiểm tra MEDIUM: sau khi người dùng ghim sen thật, agent chạy lại sen init từ bản sao
// nó kiểm soát vẫn ghi hook trỏ tới sen đã ghim; hook trỏ tới bản sao bị báo dù verify chạy từ chính bản sao; ghim bị sửa hay mất chữ ký
// thì không đường dẫn tuyệt đối nào được tin; chưa có ghim thì agent chỉ ghi được `sen` trần kèm cảnh báo.
func TestHookPinCannotBeChangedByAgentOrForged(t *testing.T) {
	isolateHarnessHome(t)
	real := fakeSenOutside(t, "real")
	stubHookSen(t, true, real)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	if _, _, err := WriteHarnessWiring(root, "claude,agy"); err != nil {
		t.Fatal(err)
	}
	pinned, ok := loadHookPin(root)
	if !ok || pinned != filepath.ToSlash(real) {
		t.Fatalf("human init must pin %s, got %q ok=%v", real, pinned, ok)
	}
	// Agent chạy sen init từ bản sao của nó (không phải người dùng ở terminal).
	agentCopy := fakeSenOutside(t, "agentcopy")
	warnings := stubHookSen(t, true, agentCopy)
	hookPinHuman = false
	if _, _, err := WriteHarnessWiring(root, "claude,agy"); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{filepath.Join(".claude", "settings.json"), filepath.Join(".agents", "hooks.json")} {
		for _, c := range collectHookCommands(t, filepath.Join(root, rel)) {
			if parts := splitHookCommand(c); len(parts) == 0 || parts[0] != pinned {
				t.Errorf("%s: agent re-init must keep the pinned sen, got %q", rel, c)
			}
		}
	}
	if got, _ := loadHookPin(root); got != pinned {
		t.Fatalf("agent re-init changed the pin to %q", got)
	}
	if len(*warnings) != 0 {
		t.Errorf("reusing a valid pin must not warn, got %v", *warnings)
	}
	if p := CheckHarnessWiring(root); len(p) != 0 {
		t.Fatalf("hooks on the pinned sen must stay clean, got %v", p)
	}
	// Hook trỏ tới bản sao của agent bị báo dù "tệp đang chạy" là chính bản sao đó.
	mutateClaudePreToolHook(t, root, func(g, h map[string]any) {
		h["command"] = filepath.ToSlash(agentCopy) + " brief --hook PreToolUse --harness claude"
	})
	if p := strings.Join(CheckHarnessWiring(root), "\n"); !strings.Contains(p, "claude: Sen PreToolUse hook removed or altered") {
		t.Fatalf("hook on the agent's own sen copy must be flagged, got %q", p)
	}
	// Ghim bị sửa (chữ ký không khớp) hoặc mất chữ ký: không còn đường dẫn tuyệt đối nào được tin, kể cả sen thật.
	pinPath, macPath := hookPinPaths(root)
	_ = os.WriteFile(pinPath, []byte(`{"bin":"`+filepath.ToSlash(agentCopy)+`"}`), 0o600)
	if _, ok := pinnedAbsolutePath(root); ok {
		t.Fatalf("a pin rewritten without the HMAC key must be rejected")
	}
	_ = os.Remove(macPath)
	if _, ok := loadHookPin(root); ok {
		t.Fatalf("a pin without its signature must be rejected")
	}
	// Dự án chưa có ghim: agent chạy init chỉ ghi được `sen` trần kèm cảnh báo.
	fresh := t.TempDir()
	_ = os.MkdirAll(filepath.Join(fresh, ".sen"), 0o755)
	warnings = stubHookSen(t, true, agentCopy)
	hookPinHuman = false
	if got := hookSenBinary(fresh); got != "sen" || len(*warnings) != 1 {
		t.Fatalf("agent init without a pin must write bare sen with a warning, got %q %v", got, *warnings)
	}
	if _, ok := loadHookPin(fresh); ok {
		t.Fatalf("agent init must not create a pin")
	}
}

// TestShadowingSenNamesCoverPathExt kiểm tra tệp sen với đuôi PATHEXT ít gặp (.vbs/.js/.wsf) ở gốc dự án cũng bị báo là can thiệp.
func TestShadowingSenNamesCoverPathExt(t *testing.T) {
	names := strings.Join(shadowingSenNames(), ",")
	for _, want := range []string{"sen.exe", "sen.cmd", "sen.bat", "sen.com", "sen.ps1", "sen.vbs", "sen.js", "sen.wsf", "sen.msc"} {
		if !strings.Contains(","+names+",", ","+want+",") {
			t.Errorf("shadow list misses %s: %s", want, names)
		}
	}
	isolateHarnessHome(t)
	root := wiredRoot(t)
	_ = os.WriteFile(filepath.Join(root, "sen.vbs"), []byte("WScript.Echo 1"), 0o644)
	if p := strings.Join(CheckHarnessWiring(root), "\n"); !strings.Contains(p, "sen.vbs") {
		t.Fatalf("root sen.vbs must be flagged, got %q", p)
	}
}

// TestPlantedRootSenCmdCannotHijackWindowsHooks chạy thật hook qua cmd.exe trong dự án có sen.cmd giả ở gốc: `sen` trần chạy nhầm bản giả (chứng minh lỗi), hook mới thì không.
func TestPlantedRootSenCmdCannotHijackWindowsHooks(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("cmd.exe current-directory lookup only exists on Windows")
	}
	isolateHarnessHome(t)
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	hostExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "hostname.exe")
	raw, err := os.ReadFile(hostExe)
	if err != nil {
		t.Fatalf("cannot read %s to stand in for the real sen: %v", hostExe, err)
	}
	real := filepath.Join(t.TempDir(), "sen.exe")
	if err := os.WriteFile(real, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	stubHookSen(t, true, real)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	if _, _, err := WriteHarnessWiring(root, "agy"); err != nil {
		t.Fatal(err)
	}
	const marker = "PLANTED-ROOT-SEN-RAN"
	if err := os.WriteFile(filepath.Join(root, "sen.cmd"), []byte("@echo "+marker+"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Một số Harness (như Claude Code) đặt NoDefaultCurrentDirectoryInExePath để cmd.exe bỏ qua thư mục hiện tại;
	// Harness khác thì không. Bỏ biến này để mô phỏng trường hợp xấu nhất mà H1 nhắm tới.
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToLower(kv), "nodefaultcurrentdirectoryinexepath=") {
			env = append(env, kv)
		}
	}
	run := func(command string) string {
		c := exec.Command(cmdExe, "/d", "/c", command)
		c.Dir = root
		c.Env = env
		out, _ := c.CombinedOutput()
		return string(out)
	}
	if out := run("sen brief --hook Stop"); !strings.Contains(out, marker) {
		t.Fatalf("baseline: bare sen in cmd.exe should pick the planted root sen.cmd, got %q", out)
	}
	for _, c := range collectHookCommands(t, filepath.Join(root, ".agents", "hooks.json")) {
		if out := run(c); strings.Contains(out, marker) {
			t.Fatalf("hook %q ran the planted root sen.cmd: %q", c, out)
		}
	}
}
