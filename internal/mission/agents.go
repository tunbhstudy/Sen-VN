// Tệp agents.go định nghĩa các backend AI Harness chạy headless cho mission (Claude Code, Codex, lệnh tùy chỉnh) và nhận diện lỗi hết hạn mức sử dụng.
package mission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Backend chạy một lượt AI Harness không tương tác trong thư mục dự án và trả về toàn bộ đầu ra văn bản.
type Backend interface {
	Name() string
	Run(ctx context.Context, dir, prompt string, logW io.Writer) (string, error)
}

// Chế độ quyền cho backend Claude Code.
const (
	PermissionSafe   = "safe"
	PermissionBypass = "bypass"
)

// claudeSafeTools là danh sách công cụ Claude Code được tự cho phép ở chế độ "safe" (hook Sen vẫn kiểm duyệt từng lệnh).
var claudeSafeTools = []string{
	"Read", "Edit", "Write", "MultiEdit", "Glob", "Grep", "NotebookEdit", "TodoWrite",
	"Bash(sen:*)", "PowerShell(sen:*)",
	"Bash(go test:*)", "Bash(go build:*)", "Bash(go vet:*)", "PowerShell(go test:*)", "PowerShell(go build:*)", "PowerShell(go vet:*)",
	"Bash(npm test:*)", "Bash(npm run:*)", "Bash(npm install:*)", "Bash(npx:*)", "Bash(node --test:*)",
	"PowerShell(npm test:*)", "PowerShell(npm run:*)", "PowerShell(npm install:*)", "PowerShell(npx:*)", "PowerShell(node --test:*)",
	"Bash(pytest:*)", "Bash(python -m pytest:*)", "PowerShell(pytest:*)", "PowerShell(python -m pytest:*)",
	"Bash(git status:*)", "Bash(git diff:*)", "Bash(git log:*)", "Bash(git add:*)", "Bash(git commit:*)", "Bash(git checkout -- :*)",
	"PowerShell(git status:*)", "PowerShell(git diff:*)", "PowerShell(git log:*)", "PowerShell(git add:*)", "PowerShell(git commit:*)", "PowerShell(git checkout -- :*)",
	"PowerShell(Get-ChildItem:*)", "PowerShell(Get-Content:*)", "PowerShell(Select-String:*)", "Bash(ls:*)", "Bash(cat:*)",
}

// commandBackend chạy một tệp thực thi với danh sách tham số dựng từ prompt (dùng chung cho Claude, Codex và lệnh tùy chỉnh).
type commandBackend struct {
	name    string
	bin     string
	build   func(dir, prompt, outFile string) []string
	outFile bool
	// promptArg = true khi prompt nằm trong argv (agent tùy chỉnh dùng {prompt}); mặc định prompt đi qua stdin để không bao giờ bị cmd.exe diễn giải.
	promptArg bool
}

// Name trả về tên backend để ghi nhật ký và báo cáo.
func (b *commandBackend) Name() string { return b.name }

// Run thực thi backend với biến môi trường tự hành, ghi toàn bộ đầu ra vào log và trả về stdout + thông điệp cuối (nếu có).
func (b *commandBackend) Run(ctx context.Context, dir, prompt string, logW io.Writer) (string, error) {
	// Bước 1: Chuẩn bị tệp nhận thông điệp cuối (Codex -o) và dựng lệnh.
	outPath := ""
	if b.outFile {
		f, err := os.CreateTemp("", "sen-mission-last-*.txt")
		if err != nil {
			return "", err
		}
		outPath = f.Name()
		_ = f.Close()
		defer os.Remove(outPath)
	}
	if b.promptArg && isBatchScript(b.bin) {
		return "", fmt.Errorf("agent %s: {prompt} cannot be passed as an argument to a .cmd/.bat script (cmd.exe would interpret it); remove {prompt} so the prompt is sent on stdin", b.name)
	}
	if b.name == "codex" && strings.HasPrefix(strings.ToLower(filepath.Base(b.bin)), "codex") {
		if err := VerifyCodexHooksPresent(dir); err != nil {
			return "", err
		}
	}
	cmd := exec.CommandContext(ctx, b.bin, b.build(dir, prompt, outPath)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "SEN_AUTONOMY=on", "SEN_MISSION=1")
	cmd.Stdin = strings.NewReader("")
	if !b.promptArg {
		cmd.Stdin = strings.NewReader(prompt)
	}
	// Bước 2: Gộp stdout/stderr vào bộ đệm và tệp log rồi chạy tới khi xong hoặc hết thời gian.
	var buf bytes.Buffer
	sink := io.Writer(&buf)
	if logW != nil {
		sink = io.MultiWriter(&buf, logW)
	}
	cmd.Stdout, cmd.Stderr = sink, sink
	runErr := cmd.Run()
	out := buf.String()
	if outPath != "" {
		if last, err := os.ReadFile(outPath); err == nil && len(bytes.TrimSpace(last)) > 0 {
			out += "\n" + string(last)
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out (watchdog killed the agent)", b.name)
	}
	return out, runErr
}

// NewClaudeBackend tạo backend Claude Code headless (`claude -p`); permission=bypass bỏ hộp thoại quyền (hook Sen vẫn chặn nhóm quan trọng).
func NewClaudeBackend(bin, permission string) Backend {
	return &commandBackend{name: "claude", bin: bin, build: func(_, _, _ string) []string {
		args := []string{"-p", "--output-format", "text"}
		if permission == PermissionBypass {
			return append(args, "--permission-mode", "bypassPermissions")
		}
		return append(args, "--permission-mode", "acceptEdits", "--allowedTools", strings.Join(claudeSafeTools, ","))
	}}
}

// VerifyCodexHooksPresent kiểm tra `.codex/hooks.json` và `.codex/config.toml` tồn tại và không rỗng trước khi chạy Codex với --dangerously-bypass-hook-trust.
func VerifyCodexHooksPresent(dir string) error {
	for _, rel := range []string{filepath.Join(".codex", "hooks.json"), filepath.Join(".codex", "config.toml")} {
		info, err := os.Stat(filepath.Join(dir, rel))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("codex hook integrity check failed: missing or empty %s (re-run `sen init` before launching codex mission)", rel)
		}
	}
	return nil
}

// NewCodexBackend tạo backend Codex headless (`codex exec`) với sandbox ghi trong workspace và tin cậy hook Sen của dự án.
func NewCodexBackend(bin, permission string) Backend {
	return &commandBackend{name: "codex", bin: bin, outFile: true, build: func(dir, _, outFile string) []string {
		args := []string{"exec", "--cd", dir, "--skip-git-repo-check", "--dangerously-bypass-hook-trust", "-o", outFile}
		if permission == PermissionBypass {
			args = append(args, "--dangerously-bypass-approvals-and-sandbox")
		} else {
			args = append(args, "--sandbox", "workspace-write")
		}
		return append(args, "-")
	}}
}

// customAgentSpec mô tả backend tùy chỉnh trong .sen/mission/agents.json (ví dụ CLI headless của Antigravity khi có).
type customAgentSpec struct {
	Name    string   `json:"name"`
	Command []string `json:"command"`
}

// loadCustomBackends đọc .sen/mission/agents.json; {dir} được thay bằng thư mục dự án, {prompt} (nếu có) nhận prompt qua argv, nếu không prompt được gửi qua stdin.
func loadCustomBackends(root string) map[string]Backend {
	out := map[string]Backend{}
	raw, err := os.ReadFile(filepath.Join(root, ".sen", "mission", "agents.json"))
	if err != nil {
		return out
	}
	var specs []customAgentSpec
	if json.Unmarshal(raw, &specs) != nil {
		return out
	}
	for _, s := range specs {
		if strings.TrimSpace(s.Name) == "" || len(s.Command) == 0 {
			continue
		}
		spec := s
		// Agent chỉ nhận prompt qua argv khi cấu hình có {prompt}; ngược lại prompt luôn đi qua stdin.
		usesArg := false
		for _, a := range spec.Command[1:] {
			usesArg = usesArg || strings.Contains(a, "{prompt}")
		}
		out[strings.ToLower(spec.Name)] = &commandBackend{name: spec.Name, bin: spec.Command[0], promptArg: usesArg, build: func(dir, prompt, _ string) []string {
			var args []string
			for _, a := range spec.Command[1:] {
				args = append(args, strings.NewReplacer("{prompt}", prompt, "{dir}", dir).Replace(a))
			}
			return args
		}}
	}
	return out
}

// ResolveBackends phân giải danh sách tên agent ("claude,codex,<custom>") thành backend chạy được, bỏ qua agent không cài trên máy.
func ResolveBackends(root string, names []string, permission string) ([]Backend, []string) {
	custom := loadCustomBackends(root)
	var backends []Backend
	var notes []string
	// Duyệt theo thứ tự ưu tiên người dùng: agent dựng sẵn tìm trên PATH/vị trí cài đặt, còn lại tra trong agents.json.
	for _, raw := range names {
		name := strings.ToLower(strings.TrimSpace(raw))
		switch name {
		case "":
			continue
		case "claude":
			if bin := findExecutable("claude", nil); bin != "" {
				backends = append(backends, NewClaudeBackend(bin, permission))
				continue
			}
		case "codex":
			if bin := findExecutable("codex", codexFallbackGlobs()); bin != "" {
				backends = append(backends, NewCodexBackend(bin, permission))
				continue
			}
		default:
			if b, ok := custom[name]; ok {
				backends = append(backends, b)
				continue
			}
		}
		notes = append(notes, fmt.Sprintf("agent %q không tìm thấy trên máy — bỏ qua", name))
	}
	return backends, notes
}

// findExecutable tìm tệp thực thi trên PATH, sau đó thử các mẫu đường dẫn cài đặt đã biết.
func findExecutable(name string, globs []string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, g := range globs {
		if matches, _ := filepath.Glob(g); len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	return ""
}

// codexFallbackGlobs trả về các vị trí cài đặt Codex desktop phổ biến (Codex CLI không luôn nằm trên PATH).
func codexFallbackGlobs() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	la := os.Getenv("LOCALAPPDATA")
	if la == "" {
		return nil
	}
	return []string{filepath.Join(la, "OpenAI", "Codex", "bin", "*", "codex.exe")}
}

// isBatchScript nhận diện tệp .cmd/.bat (Go chạy chúng qua cmd.exe, nơi đối số có thể bị diễn giải thành lệnh).
func isBatchScript(bin string) bool {
	resolved := bin
	if p, err := exec.LookPath(bin); err == nil {
		resolved = p
	}
	ext := strings.ToLower(filepath.Ext(resolved))
	return ext == ".cmd" || ext == ".bat"
}

// reRateLimit nhận diện thông báo hết hạn mức/giới hạn tốc độ của các Harness.
var reRateLimit = regexp.MustCompile(`(?i)(usage limit|rate[ _-]?limit(ed)?|quota exceeded|too many requests|\b429\b|limit reached|insufficient_quota|overloaded_error|credit balance is too low)`)

// IsRateLimited trả về true nếu lượt chạy thoát lỗi vì hết hạn mức (không tính là một lần thử); chỉ xét đuôi đầu ra khi tiến trình lỗi để tránh nhận nhầm mã "rate limiting" agent vừa viết.
func IsRateLimited(output string, err error) bool {
	if err == nil {
		return false
	}
	tail := output
	if len(tail) > 800 {
		tail = tail[len(tail)-800:]
	}
	return reRateLimit.MatchString(tail + " " + err.Error())
}

// ErrNoBackend báo không có agent nào dùng được cho mission.
var ErrNoBackend = errors.New("no usable AI agent found (install Claude Code `claude` or Codex `codex`, or define .sen/mission/agents.json)")
