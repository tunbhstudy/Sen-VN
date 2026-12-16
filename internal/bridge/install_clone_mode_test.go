// Kiểm thử đối kháng cho cờ --from-clone / -FromClone của scripts/install-sen.sh và scripts/install-sen.ps1:
// trình cài đặt không bao giờ tự đoán bản clone, chỉ build và liên kết plugin từ thư mục người dùng chỉ ra sau khi kiểm module,
// liên kết tượng trưng và chủ sở hữu; không tái dùng tệp .cache/bin chưa kiểm mã băm. Tệp này chứa phần kiểm tĩnh và PowerShell.
package bridge

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// senModuleLine là dòng module mà go.mod của một bản clone Sen-VN thật phải khai báo.
const senModuleLine = "module github.com/developerfs0110/Sen-VN\n"

// mustWrite ghi tệp test và dừng test nếu lỗi.
func mustWrite(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// plantFakeClone đặt vào dir một bản clone Sen-VN giả (go.mod đúng module, cmd/sen, scripts/<script>, plugin.json đánh dấu bằng label).
func plantFakeClone(t *testing.T, dir, scriptName string, script []byte, scriptMode os.FileMode, label string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "sen"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "go.mod"), senModuleLine, 0o644)
	mustWrite(t, filepath.Join(dir, "plugin.json"), `{"name":"`+label+`"}`, 0o644)
	mustWrite(t, filepath.Join(dir, "hooks.json"), `{"hooks":{}}`, 0o644)
	mustWrite(t, filepath.Join(dir, "scripts", scriptName), string(script), scriptMode)
}

// pluginLabel đọc plugin.json qua liên kết plugin để biết liên kết đang trỏ tới bản clone nào ("" nếu không có liên kết).
func pluginLabel(link string) string {
	raw, err := os.ReadFile(filepath.Join(link, "plugin.json"))
	if err != nil {
		return ""
	}
	return string(raw)
}

// pathWithoutGoBinary trả về PATH hiện tại sau khi bỏ mọi thư mục chứa lệnh go (go, go.exe, go.cmd, go.bat).
func pathWithoutGoBinary() string {
	var kept []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		found := false
		for _, name := range []string{"go", "go.exe", "go.cmd", "go.bat"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				found = true
				break
			}
		}
		if !found {
			kept = append(kept, dir)
		}
	}
	return strings.Join(kept, string(os.PathListSeparator))
}

// TestInstallScriptsNeverGuessTheClone kiểm tĩnh rằng không script nào suy ra bản clone từ vị trí của chính nó,
// và setup.sh / setup.cmd truyền thư mục của chính chúng qua cờ.
func TestInstallScriptsNeverGuessTheClone(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(rel string) string {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	sh := read("scripts/install-sen.sh")
	for _, want := range []string{`--from-clone)`, `cd -P -- "$FROM_CLONE"`, `refuse_untrusted_path`, `GOWORK=off GOFLAGS=-mod=readonly "$GO_BIN" build`} {
		if !strings.Contains(sh, want) {
			t.Errorf("install-sen.sh is missing %q", want)
		}
	}
	for _, banned := range []string{`dirname -- "$0"`, `-ef "`, `-x "$CACHED_BIN"`} {
		if strings.Contains(sh, banned) {
			t.Errorf("install-sen.sh must not guess the clone or reuse .cache/bin (found %q)", banned)
		}
	}
	ps1 := read("scripts/install-sen.ps1")
	for _, want := range []string{`[string]$FromClone`, `Assert-SenTrustedClonePath`, `-CommandType Application`, `$env:GOWORK = "off"`, `$env:CGO_ENABLED = $previousCgo`} {
		if !strings.Contains(ps1, want) {
			t.Errorf("install-sen.ps1 is missing %q", want)
		}
	}
	for _, banned := range []string{`$PSScriptRoot`, `$PSCommandPath`} {
		if strings.Contains(ps1, banned) {
			t.Errorf("install-sen.ps1 must not guess the clone from its own location (found %q)", banned)
		}
	}
	if !strings.Contains(read("setup.sh"), `--from-clone "$SCRIPT_DIR"`) {
		t.Error("setup.sh must pass its own folder with --from-clone")
	}
	if !strings.Contains(read("setup.cmd"), `-FromClone "%~dp0."`) {
		t.Error("setup.cmd must pass its own folder with -FromClone")
	}
}

// ps1Env chuẩn bị PowerShell, script và go.cmd giả cho các test Windows; go.cmd ghi dấu, ghi tệp đầu ra và trả mã thoát theo biến môi trường.
func ps1Env(t *testing.T) (shell string, script []byte, fakeBin string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("install-sen.ps1 targets Windows")
	}
	// Ưu tiên Windows PowerShell 5.1 vì setup.cmd gọi powershell.exe; chỉ dùng pwsh khi máy không có nó.
	var err error
	if shell, err = exec.LookPath("powershell"); err != nil {
		if shell, err = exec.LookPath("pwsh"); err != nil {
			t.Skip("PowerShell is not available")
		}
	}
	if script, err = os.ReadFile(filepath.Join("..", "..", "scripts", "install-sen.ps1")); err != nil {
		t.Fatal(err)
	}
	fakeBin = filepath.Join(t.TempDir(), "fakebin")
	mustWrite(t, filepath.Join(fakeBin, "go.cmd"),
		"@echo off\r\nif defined FAKE_GO_MARKER echo called> \"%FAKE_GO_MARKER%\"\r\nif defined FAKE_GO_OUT echo built> \"%FAKE_GO_OUT%\"\r\nexit /b %FAKE_GO_EXIT%\r\n", 0o644)
	return shell, script, fakeBin
}

// runPs1 chạy install-sen.ps1 với USERPROFILE riêng ($HOME của PowerShell theo USERPROFILE), không đụng PATH người dùng hay hooks thật.
func runPs1(t *testing.T, shell, scriptPath, home, path string, env []string, args string) (string, error) {
	t.Helper()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	command := "& " + quote(scriptPath) + " -InstallDir " + quote(filepath.Join(home, "inst")) +
		" -HooksConfigPath " + quote(filepath.Join(home, "hooks.json")) +
		" -ConfigureHooks $false -SkipUserPath -SkipCompanions " + args
	cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command)
	// Chạy trong thư mục tạm: PowerShell 5.1 với USERPROFILE giả có thể ghi bộ đệm module theo đường dẫn tương đối vào thư mục hiện tại.
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd.Dir = home
	cmd.Env = append(append(os.Environ(), "PATH="+path, "USERPROFILE="+home, "HOME="+home), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// psQuote bọc chuỗi trong nháy đơn PowerShell.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// TestInstallPs1WithoutFromCloneNeverBuildsOrLinks: chạy từ chính <clone>\scripts mà không có -FromClone thì không build, không liên kết plugin.
func TestInstallPs1WithoutFromCloneNeverBuildsOrLinks(t *testing.T) {
	shell, script, fakeBin := ps1Env(t)
	tmp := t.TempDir()
	clone := filepath.Join(tmp, "clone")
	plantFakeClone(t, clone, "install-sen.ps1", script, 0o644, "clone")
	fakeExe := filepath.Join(tmp, "fake-sen.exe")
	mustWrite(t, fakeExe, "fake", 0o644)
	marker := filepath.Join(tmp, "go-called")
	home := filepath.Join(tmp, "home")

	out, err := runPs1(t, shell, filepath.Join(clone, "scripts", "install-sen.ps1"), home,
		fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"), []string{"FAKE_GO_MARKER=" + marker, "FAKE_GO_EXIT=0"},
		"-BinarySource "+psQuote(fakeExe))
	if err != nil {
		t.Fatalf("install with -BinarySource failed:\n%s", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("installer built from its own folder without -FromClone:\n%s", out)
	}
	if label := pluginLabel(filepath.Join(home, ".gemini", "config", "plugins", "sen-vn")); label != "" {
		t.Fatalf("installer linked the plugin without -FromClone (%s):\n%s", label, out)
	}
}

// TestInstallPs1FromCloneBuildsLinksAndRefusesUnsafeInput kiểm đường đi hợp lệ của -FromClone và các trường hợp phải bị từ chối.
func TestInstallPs1FromCloneBuildsLinksAndRefusesUnsafeInput(t *testing.T) {
	shell, script, fakeBin := ps1Env(t)
	tmp := t.TempDir()
	withGo := fakeBin + string(os.PathListSeparator) + os.Getenv("PATH")
	scriptPath := filepath.Join(tmp, "installer", "scripts", "install-sen.ps1")
	mustWrite(t, scriptPath, string(script), 0o644)

	// Bước 1: -FromClone hợp lệ: build (go giả ghi tệp đầu ra), cài đúng bản vừa build, liên kết plugin; junction cũ trỏ sai chỗ bị thay.
	clone := filepath.Join(tmp, "clone")
	plantFakeClone(t, clone, "install-sen.ps1", script, 0o644, "good-clone")
	other := filepath.Join(tmp, "other")
	plantFakeClone(t, other, "install-sen.ps1", script, 0o644, "stale-target")
	home := filepath.Join(tmp, "home")
	link := filepath.Join(home, ".gemini", "config", "plugins", "sen-vn")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, other).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v\n%s", err, out)
	}
	built := filepath.Join(clone, ".cache", "bin", "sen.exe")
	out, err := runPs1(t, shell, scriptPath, home, withGo, []string{"FAKE_GO_OUT=" + built, "FAKE_GO_EXIT=0"}, "-FromClone "+psQuote(clone))
	if err != nil {
		t.Fatalf("-FromClone install failed:\n%s", out)
	}
	if raw, _ := os.ReadFile(filepath.Join(home, "inst", "sen.exe")); strings.TrimSpace(string(raw)) != "built" {
		t.Fatalf("expected the freshly built sen.exe to be installed, got %q:\n%s", raw, out)
	}
	if label := pluginLabel(link); !strings.Contains(label, "good-clone") {
		t.Fatalf("expected the plugin link to be replaced with the -FromClone folder, got %q:\n%s", label, out)
	}

	// Bước 2: các đầu vào phải bị từ chối, không build và không cài tệp .cache\bin\sen.exe có sẵn.
	wrongModule := filepath.Join(tmp, "wrong-module")
	plantFakeClone(t, wrongModule, "install-sen.ps1", script, 0o644, "wrong")
	mustWrite(t, filepath.Join(wrongModule, "go.mod"), "module example.com/evil\n", 0o644)
	stale := filepath.Join(tmp, "stale")
	plantFakeClone(t, stale, "install-sen.ps1", script, 0o644, "stale")
	mustWrite(t, filepath.Join(stale, ".cache", "bin", "sen.exe"), "planted", 0o644)
	junctionClone := filepath.Join(tmp, "junction-clone")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junctionClone, clone).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v\n%s", err, out)
	}
	cases := []struct {
		name, args, path, wantMsg string
		env                       []string
	}{
		{"wrong module", "-FromClone " + psQuote(wrongModule), withGo, "is not a Sen-VN clone", []string{"FAKE_GO_EXIT=0"}},
		{"failed build", "-FromClone " + psQuote(stale), withGo, "go build failed", []string{"FAKE_GO_EXIT=1"}},
		{"no go", "-FromClone " + psQuote(stale), pathWithoutGoBinary(), "needs Go", nil},
		{"mixed sources", "-FromClone " + psQuote(clone) + " -Update", withGo, "cannot be combined", []string{"FAKE_GO_EXIT=0"}},
		{"junction root", "-FromClone " + psQuote(junctionClone), withGo, "junction or symbolic link", []string{"FAKE_GO_EXIT=0"}},
	}
	for _, tc := range cases {
		caseHome := filepath.Join(tmp, "home-"+strings.ReplaceAll(tc.name, " ", "-"))
		marker := filepath.Join(caseHome, "go-called")
		env := append([]string{"FAKE_GO_MARKER=" + marker}, tc.env...)
		out, err := runPs1(t, shell, scriptPath, caseHome, tc.path, env, tc.args)
		if err == nil || !strings.Contains(out, tc.wantMsg) {
			t.Errorf("%s: expected failure mentioning %q, got err=%v:\n%s", tc.name, tc.wantMsg, err, out)
		}
		if raw, err := os.ReadFile(filepath.Join(caseHome, "inst", "sen.exe")); err == nil {
			t.Errorf("%s: installer installed %q despite refusing:\n%s", tc.name, raw, out)
		}
		if tc.name != "failed build" {
			if _, err := os.Stat(marker); err == nil {
				t.Errorf("%s: installer ran go build on refused input:\n%s", tc.name, out)
			}
		}
	}
}
