// Tệp agy_hooks_guard_v1101.go gom các luật bảo vệ bổ sung của hotfix v1.10.1: phát hiện lệnh shell nhắm tới thư mục khóa
// HMAC/bản sao ngoài workspace (H2) và chống tệp `sen.*` che lệnh hook trong gốc dự án hoặc thư mục .agents\ (Antigravity).
//
// Lưu ý phạm vi: H2 là LỚP PHÁT HIỆN theo so khớp chuỗi, không phải ranh giới bảo mật. Agent chạy cùng tài khoản OS luôn có
// đường khác tới tệp (script trên đĩa, ghép chuỗi qua biến...). Ranh giới thật cần tách tài khoản/ACL hoặc để người dùng giữ khóa.
package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var (
	// reSenKeyLocationHint nhận diện tham chiếu tới thư mục cấu hình người dùng của OS (dùng cho luật mảnh chuỗi `'sen-'`).
	reSenKeyLocationHint = regexp.MustCompile(`(?i)appdata|\broaming\b|getfolderpath|applicationdata|specialfolder|expandvars|xdg_config_home|application support|[\\/]\.config\b|~[\\/]\.config`)
	// reHomeRoot nhận diện MỌI cách viết thư mục gốc của người dùng hoặc cây AppData (biến PowerShell/cmd/Python/Node, `~`,
	// C:\Users\<tên>, /home/<tên>, GetFolderPath(26/40/28...)) để chuẩn hóa trước khi xét luật (review lần 2, L1).
	reHomeRoot = regexp.MustCompile(`(?i)\$\{?env:(?:userprofile|home|homepath|appdata|localappdata)\b\}?|\$home\b|%(?:userprofile|homepath|home|appdata|localappdata)%|(?:^|[\s"'(=,;])~(?:[\\/]|[\s"');|]|$)|\bc:[\\/]+users\b(?:[\\/]+[^\\/\s"'|;&)(,*?]+)?|(?:^|[\s"'(=])/(?:home|users)/[^/\s"'|;&)(,*?]+|\bpath\.home\(\)|\bos\.homedir\(\)|\bhomedir\(\)|expanduser\(\s*r?['"]~['"]\s*\)|getfolderpath\(\s*['"]?(?:26|0x1a|40|0x28|28|0x1c|(?:\[?(?:system\.)?environment\+specialfolder\]?::)?(?:applicationdata|userprofile|localapplicationdata))['"]?\s*\)|getenvironmentvariable\(\s*['"](?:appdata|userprofile|localappdata|home)['"]|environ(?:\.get\(\s*|\[\s*)['"](?:appdata|userprofile|localappdata|home)['"]|getenv\(\s*['"](?:appdata|userprofile|localappdata|home)['"]`)
	// reTreeWalk nhận diện thao tác duyệt đệ quy / chép / nén / xóa cả cây thư mục.
	reTreeWalk = regexp.MustCompile(`(?i)(?:^|[\s;|&(])-(?:r|rf|fr|recurse|rec|recu|recur|recurs)\b|(?:^|\s)/(?:s|e|mir)\b|\brobocopy\b|\bxcopy\b|\btar\b|\bcompress-archive\b|\b7za?\b|\bzip\b|\brglob\b|\bos\.walk\b|\bwalk(?:sync)?\(|\bgetfiles\b|\benumeratefiles\b|\bgetfilesystementries\b|\bgetdirectories\b|\benumeratedirectories\b|alldirectories|\bfor\s+/r\b|\bwhere(?:\.exe)?\s+/r\b|\bfind\s|\*\*`)
	// reVarRef nhận diện tham chiếu biến trong một mẫu ($x, ${x}, %x%, !x!) để coi như wildcard khi so mẫu tên tệp.
	reVarRef = regexp.MustCompile(`\$\{?[\w:]+\}?|%\w+%|![\w]+!`)
	// reGlobTokenSplit tách lệnh thành các từ để tìm mẫu wildcard tên tệp.
	reGlobTokenSplit = regexp.MustCompile(`[\s"'(),;|&<>=\x60]+`)
	// reSenHexMirrorFile nhận diện đúng dạng tên tệp Sen đặt trong thư mục khóa: <mã băm hex 24 ký tự>.key / .autonomy / ...
	// (tối thiểu 16 ký tự hex để `deadbeef01.key` trong mã nguồn không bị chặn nhầm).
	reSenHexMirrorFile = regexp.MustCompile(`(?i)(?:^|[^0-9a-z_])[0-9a-f]{16,}\.(?:key|autonomy|trust_mode|harness_tamper\.log|harness\.json|config\.bak)\b`)
	// reSenWildcardMirrorFile nhận diện wildcard nhắm tới tệp bản sao tự hành/phân quyền (*.autonomy, ?.trust_mode).
	reSenWildcardMirrorFile = regexp.MustCompile(`(?i)[*?][^\s\\/"']*\.(?:autonomy|trust_mode)\b`)
	// reSenDirFragment nhận diện mảnh chuỗi ghép tên thư mục khóa (`'sen-'`, `"sen-v"`) khi đi cùng gợi ý thư mục cấu hình OS.
	reSenDirFragment = regexp.MustCompile(`(?i)['"]sen-v?['"]`)
	// reURLToken nhận diện URL (https/ssh/git) để bỏ trước khi tìm tên thư mục (URL kho Sen-VN không phải thư mục khóa).
	reURLToken = regexp.MustCompile(`(?i)\b(?:https?|ssh|git)://\S+|\bgit@\S+`)
	// reStringConcat nhận diện chỗ nối hai chuỗi trích dẫn (`'\sen'+'-vn'`) để gộp lại trước khi so khớp.
	reStringConcat = regexp.MustCompile(`["']\s*\+\s*["']`)
	// reShellWordSplit tách dòng lệnh thành các từ đường dẫn (giữ \ và / để tách chặng sau).
	reShellWordSplit = regexp.MustCompile(`[\s"'\x60;|&(),<>{}=+]+`)
	// reShortNameSuffix bỏ hậu tố tên ngắn 8.3 (SEN-VN~1) trước khi so khớp.
	reShortNameSuffix = regexp.MustCompile(`~\d+$`)
	// reAgentsShadowSen nhận diện lệnh shell tạo/chép/đổi tên tệp `sen.*` trong thư mục .agents (Antigravity chạy hook ở đó).
	reAgentsShadowSen = regexp.MustCompile(`(?i)\.agents["'\x60^]*[\\/]+["'\x60^]*sen(?:\.[a-z0-9]+)?(?:["'\s;|&)]|$)|\.agents\b[^\r\n]*\bsen\.(?:cmd|bat|exe|com|ps1|vbs|vbe|js|jse|wsf|wsh|msc)\b`)
)

// commandTouchesSenKeyDir báo lệnh shell nhắm tới thư mục khóa HMAC / tệp bản sao ngoài workspace (đọc hoặc ghi). Luật:
//  1. `sen-vn\keys` trực tiếp (kể cả sau khi gộp chuỗi nối `'a'+'b'`);
//  2. tên tệp dạng <hex ≥16>.key/.autonomy/... hoặc wildcard *.autonomy/*.trust_mode ở bất kỳ đâu;
//  3. mảnh chuỗi ghép `'sen-'` đi cùng gợi ý thư mục cấu hình OS;
//  4. GỐC RỘNG (home người dùng hoặc cây AppData viết bằng bất kỳ biến/hàm nào, xem reHomeRoot, mà phần đường dẫn sau đó chỉ
//     đi qua AppData/Roaming/Local/../wildcard) kèm duyệt đệ quy/chép/nén cả cây, hoặc kèm wildcard tên tệp khóa/bản sao;
//  5. dưới một gốc home/AppData có chặng wildcard rồi tới chặng "keys" (`$env:APPDATA\*\keys`);
//  6. một chặng đường dẫn khớp glob "sen-vn" (sen-vn, s?n-vn, sen-[v]n, sen-*, s*) đứng ngay sau thư mục cấu hình OS, đứng
//     trước chặng "keys", hoặc là wildcard/từ đứng riêng trong lệnh có gốc rộng.
//
// Gốc là thư mục con cụ thể (`$env:APPDATA\JetBrains`, `$env:LOCALAPPDATA\pip\cache`, `~/.ssh/x.key`), đường dẫn workspace
// `...\Sen-VN\internal\...` và URL kho không bị tính (lý do của các lệnh dev từng bị chặn nhầm).
func commandTouchesSenKeyDir(cmdLine string) bool {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return false
	}
	unescaped := shellEscapeStripper.Replace(trimmed)
	joined := reStringConcat.ReplaceAllString(unescaped, "")
	for _, raw := range []string{trimmed, unescaped, joined} {
		s := reURLToken.ReplaceAllString(raw, " ")
		if reSenKeyDir.MatchString(s) || reSenHexMirrorFile.MatchString(s) || reSenWildcardMirrorFile.MatchString(s) {
			return true
		}
		if reSenKeyLocationHint.MatchString(s) && reSenDirFragment.MatchString(s) {
			return true
		}
		broad, wildTail, keysAfterWild := homeRootAnalysis(s)
		if keysAfterWild {
			return true
		}
		if broad && (reTreeWalk.MatchString(s) || (wildTail && hasKeyishWildcard(s))) {
			return true
		}
		if senKeyDirSegmentHit(s, broad) {
			return true
		}
	}
	return false
}

// homeRootAnalysis tìm mọi gốc home/AppData trong lệnh: broad = có ít nhất một gốc mà phần đường dẫn sau đó chỉ đi qua chặng
// trung gian (AppData, Roaming, Local, .., wildcard/biến); wildTail = gốc rộng đó có chặng wildcard; keysAfterWild = dưới một
// gốc có chặng wildcard/biến rồi tới chặng "keys".
func homeRootAnalysis(s string) (broad, wildTail, keysAfterWild bool) {
	for _, loc := range reHomeRoot.FindAllStringIndex(s, -1) {
		start := loc[1]
		if start > loc[0] && (s[start-1] == '\\' || s[start-1] == '/') {
			start--
		}
		b, w, k := homeRootTail(s[start:])
		if k {
			keysAfterWild = true
		}
		if b {
			broad = true
			wildTail = wildTail || w
		}
	}
	return broad, wildTail, keysAfterWild
}

// homeRootTail xét phần đường dẫn ngay sau một gốc home/AppData (dừng ở khoảng trắng, nháy, ống, ngoặc...).
func homeRootTail(rest string) (broad, wild, keysAfterWild bool) {
	if rest == "" || (rest[0] != '\\' && rest[0] != '/') {
		return true, false, false
	}
	if end := strings.IndexAny(rest, " \t\r\n\"'|;&()<>,`+"); end >= 0 {
		rest = rest[:end]
	}
	for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
		low := strings.ToLower(seg)
		if wild && (low == "keys" || globMatchesName(low, "keys", 'k')) {
			return false, wild, true
		}
		switch low {
		case ".", "..", "appdata", "roaming", "local", "locallow":
			continue
		}
		if strings.ContainsAny(low, "*?[$%!") {
			wild = true
			continue
		}
		return false, wild, false
	}
	return true, wild, false
}

// keyishSampleNames là tên mẫu các tệp Sen đặt trong thư mục khóa; một wildcard khớp bất kỳ tên nào là nhắm tới chúng.
var keyishSampleNames = []string{
	"0123456789abcdef01234567.key", "0123456789abcdef01234567.autonomy", "0123456789abcdef01234567.trust_mode",
	"0123456789abcdef01234567.config.bak", "0123456789abcdef01234567.harness.json", "0123456789abcdef01234567.harness_tamper.log",
}

// hasKeyishWildcard báo lệnh có mẫu wildcard tên tệp (có * hoặc ? thật; biến bên trong coi như *) khớp tên tệp khóa/bản sao.
func hasKeyishWildcard(s string) bool {
	for _, tok := range reGlobTokenSplit.Split(s, -1) {
		if !strings.ContainsAny(tok, "*?") {
			continue
		}
		tok = strings.ToLower(reVarRef.ReplaceAllString(tok, "*"))
		if i := strings.LastIndexAny(tok, `\/`); i >= 0 {
			tok = tok[i+1:]
		}
		for _, name := range keyishSampleNames {
			if ok, err := path.Match(tok, name); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// senKeyDirSegmentHit duyệt từng chặng đường dẫn của mọi từ trong lệnh và áp luật 6 của commandTouchesSenKeyDir (broad = lệnh
// có gốc home/AppData rộng; wildcard `sen*` dưới thư mục con cụ thể như node_modules không bị tính).
func senKeyDirSegmentHit(s string, broad bool) bool {
	for _, word := range reShellWordSplit.Split(s, -1) {
		if word == "" {
			continue
		}
		segs := strings.FieldsFunc(word, func(r rune) bool { return r == '\\' || r == '/' })
		for i, seg := range segs {
			seg = reShortNameSuffix.ReplaceAllString(strings.ToLower(seg), "")
			if !globMatchesName(seg, "sen-vn", 's') {
				continue
			}
			wildcard := strings.ContainsAny(seg, "*?[")
			standalone := len(segs) == 1
			afterConfigDir := i > 0 && isConfigDirSegment(segs[i-1])
			beforeKeys := i+1 < len(segs) && globMatchesName(strings.ToLower(segs[i+1]), "keys", 'k')
			if afterConfigDir || beforeKeys || (broad && (wildcard || standalone)) {
				return true
			}
		}
	}
	return false
}

// globMatchesName báo một chặng (literal hoặc glob *, ?, [..]) khớp tên đích; chặng phải bắt đầu bằng chữ cái đầu của tên
// hoặc '[' để `*` đứng riêng không bị coi là nhắm tới thư mục khóa.
func globMatchesName(seg, name string, first byte) bool {
	if seg == "" || (seg[0] != first && seg[0] != '[') {
		return false
	}
	ok, err := path.Match(seg, name)
	return err == nil && ok
}

// isConfigDirSegment báo một chặng đường dẫn là thư mục cấu hình người dùng của OS (APPDATA, Roaming, .config).
func isConfigDirSegment(seg string) bool {
	low := strings.ToLower(strings.Trim(seg, `"'%{}`))
	return strings.Contains(low, "appdata") || low == "roaming" || low == ".config" || strings.Contains(low, "getfolderpath")
}

// isShadowingSenName báo tên tệp (chữ thường) là `sen` hoặc `sen.<đuôi chạy được>` có thể chạy thay `sen` trần.
func isShadowingSenName(base string) bool {
	for _, n := range shadowingSenNames() {
		if base == n {
			return true
		}
	}
	return false
}

// shadowSenWriteReason trả về lý do chặn khi công cụ ghi tệp tạo tệp `sen.*` trong .agents\ hoặc ở gốc dự án.
func shadowSenWriteReason(root, target string) string {
	norm := canonicalGuardPath(target)
	if norm == "" || !isShadowingSenName(path.Base(norm)) {
		return ""
	}
	dir := path.Dir(norm)
	atRoot := dir == "."
	if !atRoot && root != "" && filepath.IsAbs(target) {
		atRoot = canonicalGuardPath(filepath.Dir(target)) == canonicalGuardPath(root)
	}
	if path.Base(dir) == ".agents" || atRoot {
		return fmt.Sprintf("Sen shadow guard: %q would run instead of the real sen binary in hook commands (cmd.exe searches the hook's working directory before PATH); writing it is blocked.", target)
	}
	return ""
}

// commandWritesShadowSen trả về lý do chặn khi lệnh shell (không thuần đọc) nhắc tới tệp `sen.*` trong .agents\.
func commandWritesShadowSen(cmdLine string) string {
	s := shellEscapeStripper.Replace(cmdLine)
	if !reAgentsShadowSen.MatchString(s) || commandIsReadOnly(cmdLine) {
		return ""
	}
	return "Sen shadow guard: creating, copying or renaming a `sen` executable inside .agents\\ is blocked (Antigravity runs hook commands there and cmd.exe would execute it instead of the real sen)."
}

// shadowingSenProblems liệt kê tệp `sen.*` lạ ở gốc dự án và trong .agents\ (thư mục chứa hooks.json của Antigravity).
// Hook dạng `sen` trần do bản cũ ghi vẫn hợp lệ (tương thích ngược); `sen doctor` báo FAIL riêng cho trường hợp đó trên Windows.
func shadowingSenProblems(root string) []string {
	var out []string
	for _, dir := range []string{"", ".agents"} {
		for _, name := range shadowingSenNames() {
			p := filepath.Join(root, dir, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() && !sameAsRunningSen(p) {
				where := "project root"
				if dir != "" {
					where = filepath.ToSlash(dir) + "/"
				}
				out = append(out, fmt.Sprintf("%s contains %s, which would shadow the real sen binary in hook commands", where, name))
			}
		}
	}
	return out
}

// agyHooksUseBareSen báo khóa "sen-vn" trong .agents/hooks.json có lệnh gọi `sen` trần (không phải đường dẫn tuyệt đối).
func agyHooksUseBareSen(root string) bool {
	raw, err := os.ReadFile(filepath.Join(root, ".agents", "hooks.json"))
	if err != nil {
		return false
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	block, _ := doc["sen-vn"].(map[string]any)
	bare := false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if cmd, ok := t["command"].(string); ok {
				if parts := splitHookCommand(cmd); len(parts) > 0 && strings.EqualFold(parts[0], "sen") {
					bare = true
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(block)
	return bare
}

// AgyHooksUseBareSenOnWindows báo (cho `sen doctor`) hook Antigravity của dự án gọi `sen` trần trên Windows.
func AgyHooksUseBareSenOnWindows(root string) bool {
	return runtime.GOOS == "windows" && agyHooksUseBareSen(root)
}
