// Tệp prepush_target.go xác định dự án mà mỗi lệnh push/deploy thực sự nhắm tới (git -C, cd/Set-Location) để cổng security-audit kiểm đúng sổ cái; mọi trường hợp mơ hồ đều quay về kiểm thư mục hiện tại (fail-closed).
package bridge

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// prePushLedgerCheck và prePushStoreCheck là điểm áp cổng security-audit lên sổ cái dự án đích / dự án hiện tại (biến gói để kiểm thử ghi nhận dự án nào được kiểm).
var (
	prePushLedgerCheck = checkProjectLedgerPrePush
	prePushStoreCheck  = checkStorePrePushSecurityAudit
)

// pushDirChangeBins là các lệnh đổi thư mục làm việc được theo dõi khi gán đích cho đoạn push.
var pushDirChangeBins = map[string]bool{
	"cd": true, "chdir": true, "set-location": true, "sl": true, "push-location": true, "pushd": true,
}

// pushDirRestoreBins là các lệnh quay lại thư mục trước đó; sau chúng không còn biết chắc thư mục hiện tại.
var pushDirRestoreBins = map[string]bool{"popd": true, "pop-location": true}

// pushGitRedirectMarkers là các dấu hiệu đổi kho git ngầm (biến môi trường hoặc cờ) khiến -C/cd không còn quyết định kho bị push.
var pushGitRedirectMarkers = []string{"git_dir", "git_work_tree", "--git-dir", "--work-tree", "$(", "`"}

// resolvePushTargetDirs trả về thư mục làm việc thực tế của từng đoạn push/deploy và cờ unresolved khi có đoạn không xác định chắc chắn được (phải kiểm thêm thư mục hiện tại).
func resolvePushTargetDirs(cmdLine, baseDir string) (dirs []string, unresolved bool) {
	seen := map[string]bool{}
	add := func(d string) {
		key := strings.ToLower(filepath.Clean(d))
		if !seen[key] {
			seen[key] = true
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	// Bước 1: Lệnh có thể đổi kho git ngầm -> mơ hồ toàn bộ; vẫn gom mọi thư mục đích nhắc tới để kiểm thêm (chặt hơn, không lỏng hơn).
	low := strings.ToLower(cmdLine)
	for _, m := range pushGitRedirectMarkers {
		if strings.Contains(low, m) {
			for _, raw := range extractCommandTargetDirs(cmdLine) {
				if d, ok := joinPushDir(baseDir, raw); ok {
					add(d)
				}
			}
			return dirs, true
		}
	}
	// Bước 2: Duyệt tuần tự từng đoạn, theo dõi thư mục hiện tại qua cd khi cấu trúc lệnh cho phép mang trạng thái sang đoạn sau.
	carryOK := !hasUnquotedSubshellOrPipe(cmdLine)
	cur, curKnown := baseDir, strings.TrimSpace(baseDir) != ""
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := tokenizeShellSegment(seg)
		if len(tokens) == 0 {
			continue
		}
		bin := normalizeBinaryBaseName(tokens[0])
		if pushDirChangeBins[bin] {
			next, ok := "", false
			if carryOK && curKnown {
				next, ok = dirChangeTarget(cur, tokens[1:])
			}
			cur, curKnown = next, ok
			continue
		}
		if pushDirRestoreBins[bin] {
			curKnown = false
			continue
		}
		if hit, _ := commandIsPushOrDeploy(seg); !hit {
			continue
		}
		// Bước 3: Đoạn push chỉ được gán đích khi chính nó là lệnh push trực tiếp (không bọc trong shell khác hay chuỗi lồng).
		dir, ok := attributedPushDir(bin, tokens, cur, curKnown)
		if !ok {
			unresolved = true
			if curKnown {
				add(cur)
			}
			continue
		}
		add(dir)
	}
	return dirs, unresolved
}

// attributedPushDir trả về thư mục thực thi của một đoạn push trực tiếp (áp dụng đúng một `git -C <dir>`); ok=false nếu đoạn bọc lệnh khác hoặc đích mơ hồ.
func attributedPushDir(bin string, tokens []string, cur string, curKnown bool) (string, bool) {
	if !curKnown || bin == "" {
		return "", false
	}
	if hit, _ := matchPushOrDeploySubcommand(bin, tokens[1:]); !hit {
		return "", false
	}
	for _, tok := range tokens[1:] {
		if hit, _ := commandIsPushOrDeploy(tok); hit && strings.ContainsAny(tok, " \t\r\n;|&") {
			return "", false
		}
	}
	if bin != "git" {
		return cur, true
	}
	// Chỉ cờ -C đứng trước lệnh con mới đổi thư mục của git; -C lặp lại hoặc xuất hiện sau lệnh con bị coi là mơ hồ.
	isUpperC := func(tok string) bool { return strings.TrimSpace(shellEscapeStripper.Replace(tok)) == "-C" }
	dir, seenC, i := cur, false, 1
	for ; i < len(tokens); i++ {
		if isUpperC(tokens[i]) {
			if seenC || i+1 >= len(tokens) {
				return "", false
			}
			seenC = true
			next, ok := joinPushDir(cur, tokens[i+1])
			if !ok {
				return "", false
			}
			dir = next
			i++
			continue
		}
		flag := normalizeShellToken(tokens[i])
		if !strings.HasPrefix(flag, "-") {
			break
		}
		if isGlobalValueFlag("git", flag) {
			i++
		}
	}
	for ; i < len(tokens); i++ {
		if isUpperC(tokens[i]) {
			return "", false
		}
	}
	return dir, true
}

// dirChangeTarget tính thư mục mới sau cd/Set-Location với đúng một đối số đường dẫn tường minh (chấp nhận -Path/-LiteralPath và /d của cmd); ok=false nếu mơ hồ.
func dirChangeTarget(cur string, args []string) (string, bool) {
	// Gom đối số vị trí; cờ lạ (kể cả `cd -`) khiến thư mục đích không xác định được.
	var positional []string
	for i := 0; i < len(args); i++ {
		a := normalizeShellToken(args[i])
		switch {
		case a == "-path" || a == "-literalpath":
			if i+1 >= len(args) {
				return "", false
			}
			positional = append(positional, args[i+1])
			i++
		case a == "/d":
			continue
		case strings.HasPrefix(a, "-"):
			return "", false
		default:
			positional = append(positional, args[i])
		}
	}
	if len(positional) != 1 {
		return "", false
	}
	return joinPushDir(cur, positional[0])
}

// joinPushDir ghép đường dẫn đích với thư mục hiện tại; từ chối giá trị rỗng, cờ, biến môi trường hay ~ ở đầu (thư mục home) vì không thể tính tĩnh; ~ giữa đường dẫn (tên ngắn 8.3) vẫn hợp lệ.
func joinPushDir(cur, raw string) (string, bool) {
	p := strings.Trim(strings.TrimSpace(shellEscapeStripper.Replace(raw)), `"'`)
	if p == "" || strings.HasPrefix(p, "-") || strings.HasPrefix(p, "~") || strings.ContainsAny(p, "$%") {
		return "", false
	}
	p = filepath.FromSlash(strings.ReplaceAll(p, `\`, "/"))
	if !filepath.IsAbs(p) {
		if strings.TrimSpace(cur) == "" {
			return "", false
		}
		p = filepath.Join(cur, p)
	}
	return filepath.Clean(p), true
}

// hasUnquotedSubshellOrPipe phát hiện ống dẫn, subshell, khối lệnh, biến hoặc `&` đơn (chạy nền) ngoài dấu nháy: khi đó cd không chắc mang sang đoạn sau.
func hasUnquotedSubshellOrPipe(cmdLine string) bool {
	// Quét từng ký tự ngoài dấu nháy; `&&` là nối tuần tự an toàn, `&` đơn là chạy nền.
	var quote rune
	rs := []rune(cmdLine)
	for i, r := range rs {
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'':
			quote = r
		case '|', '(', ')', '{', '}', '$', '`':
			return true
		case '&':
			prevAmp := i > 0 && rs[i-1] == '&'
			nextAmp := i+1 < len(rs) && rs[i+1] == '&'
			if !prevAmp && !nextAmp {
				return true
			}
		}
	}
	return false
}

// sameProjectRoot so sánh hai thư mục dự án sau khi giải symlink/junction (không phân biệt hoa thường trên Windows).
func sameProjectRoot(a, b string) bool {
	norm := func(p string) string {
		p = filepath.Clean(p)
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		if runtime.GOOS == "windows" {
			p = strings.ToLower(p)
		}
		return p
	}
	return strings.TrimSpace(a) != "" && strings.TrimSpace(b) != "" && norm(a) == norm(b)
}

// gitDirIsRedirectFile trả về true khi .git của dự án là tệp gitdir (worktree/submodule) có thể trỏ tới kho của dự án khác.
func gitDirIsRedirectFile(projectRoot string) bool {
	info, err := os.Lstat(filepath.Join(projectRoot, ".git"))
	return err == nil && !info.IsDir()
}

// checkProjectLedgerPrePush mở sổ cái của dự án đích và áp cổng security-audit; sổ cái tồn tại nhưng không mở được thì chặn (fail-closed).
func checkProjectLedgerPrePush(projectRoot, target string) (string, string) {
	dbPath := filepath.Join(projectRoot, ".sen", "state.db")
	childSt, err := storage.Open(dbPath)
	if err != nil {
		return "deny", "SEN-STD-SEC-001 Pre-Push/Deploy Security Audit Gate: không mở được sổ cái của dự án đích " + projectRoot + " để kiểm `" + target + "` (" + err.Error() + ")."
	}
	defer childSt.Close()
	return checkStorePrePushSecurityAudit(childSt, projectRoot, target)
}

// resolvePushProjectRoot trả về thư mục dự án Sen (có sổ cái) chứa dir; ok=false nếu dir không thuộc dự án Sen nào.
func resolvePushProjectRoot(dir, baseDir string) (string, bool) {
	pr, found := workspace.ResolveNearestProjectRoot(dir, baseDir)
	if !found || strings.TrimSpace(pr) == "" {
		return "", false
	}
	return pr, true
}
