// Tệp harness_wiring.go ghi nhận và kiểm tra hook Sen còn nguyên trong cấu hình Claude Code/Codex/Antigravity: bảo vệ bậc hai khi agent đã gỡ hook (hook bị gỡ thì không thể tự chặn).
package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// harnessRecordPath là tệp ghi nhận các Harness đã được `sen init` nối hook (nằm trong .sen, agent không được ghi).
func harnessRecordPath(root string) string { return filepath.Join(root, ".sen", "harness.json") }

// harnessMirrorBase trả về tiền tố đường dẫn bản sao ngoài workspace (cạnh khóa HMAC dự án); biến gói để kiểm thử thay thế. Xóa bản trong .sen không làm giảm phạm vi kiểm tra vì Sen dùng hợp của hai bản.
var harnessMirrorBase = func(root string) string {
	p, err := workspace.ProjectHMACKeyPath(root)
	if err != nil || strings.TrimSpace(p) == "" {
		return ""
	}
	return strings.TrimSuffix(p, filepath.Ext(p))
}

// harnessMirrorPath ghép tiền tố bản sao ngoài workspace với hậu tố tệp (rỗng nếu không xác định được thư mục người dùng).
func harnessMirrorPath(root, suffix string) string {
	base := harnessMirrorBase(root)
	if base == "" {
		return ""
	}
	return base + suffix
}

// harnessConfigFiles ánh xạ Harness sang tệp cấu hình hook tương ứng.
var harnessConfigFiles = map[string]string{
	HarnessClaude: filepath.Join(".claude", "settings.json"),
	HarnessCodex:  filepath.Join(".codex", "hooks.json"),
	HarnessAgy:    filepath.Join(".agents", "hooks.json"),
}

// recordHarnessWiring hợp nhất danh sách Harness vừa nối vào .sen/harness.json và bản sao ngoài workspace (bỏ qua nếu dự án chưa có thư mục .sen).
func recordHarnessWiring(root string, harnesses []string) error {
	if _, err := os.Stat(filepath.Join(root, ".sen")); err != nil {
		return nil
	}
	set := map[string]bool{}
	for _, h := range loadHarnessRecord(root) {
		set[h] = true
	}
	for _, h := range harnesses {
		set[h] = true
	}
	var list []string
	for h := range set {
		list = append(list, h)
	}
	sort.Strings(list)
	data, _ := json.Marshal(map[string]any{"harnesses": list})
	if mirror := harnessMirrorPath(root, ".harness.json"); mirror != "" {
		_ = workspace.WriteFileAtomic(mirror, data, 0o600)
	}
	return workspace.WriteFileAtomic(harnessRecordPath(root), data, 0o600)
}

// readHarnessList đọc danh sách Harness từ một tệp ghi nhận (rỗng nếu thiếu/hỏng).
func readHarnessList(path string) []string {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rec struct {
		Harnesses []string `json:"harnesses"`
	}
	_ = json.Unmarshal(raw, &rec)
	return rec.Harnesses
}

// loadHarnessRecord trả về HỢP danh sách Harness trong .sen/harness.json và bản sao ngoài workspace (agent sửa/xóa một bản không thu hẹp được phạm vi kiểm tra).
func loadHarnessRecord(root string) []string {
	set := map[string]bool{}
	for _, h := range append(readHarnessList(harnessRecordPath(root)), readHarnessList(harnessMirrorPath(root, ".harness.json"))...) {
		set[h] = true
	}
	var list []string
	for h := range set {
		list = append(list, h)
	}
	sort.Strings(list)
	return list
}

// requiredHookEvents là các sự kiện bắt buộc phải còn hook Sen trong cấu hình kiểu Claude/Codex.
var requiredHookEvents = []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"}

// harnessUserHome trả về thư mục home thật của người dùng qua API hồ sơ OS, không đọc USERPROFILE/HOME mà agent tự đặt (biến gói để kiểm thử thay thế); cấu hình toàn cục ở đây cũng có thể tắt hook dự án.
var harnessUserHome = workspace.TrustedUserHomeDir

// envConfigDir trả về thư mục cấu hình do biến môi trường trỏ tới (CLAUDE_CONFIG_DIR/CODEX_HOME) để kiểm THÊM bên cạnh vị trí mặc định.
func envConfigDir(name string) string {
	return strings.TrimSpace(os.Getenv(name))
}

// harnessTamperLogPath là nhật ký "dính" ghi lại mọi lần phát hiện hook bị can thiệp; chỉ người dùng (sen init ở terminal thật) mới xóa được.
func harnessTamperLogPath(root string) string {
	return filepath.Join(root, ".sen", "harness_tamper.log")
}

// RecordHarnessTamper ghi nối các vấn đề hook vào nhật ký dính trong .sen và bản sao ngoài workspace để việc tắt hook rồi khôi phục (hoặc xóa nhật ký trong dự án) vẫn để lại dấu vết.
func RecordHarnessTamper(root string, problems []string) {
	if len(problems) == 0 || strings.TrimSpace(root) == "" {
		return
	}
	if _, err := os.Stat(filepath.Join(root, ".sen")); err != nil {
		return
	}
	msg := strings.Join(problems, "; ")
	line := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339), msg)
	for _, path := range []string{harnessTamperLogPath(root), harnessMirrorPath(root, ".harness_tamper.log")} {
		if path == "" {
			continue
		}
		// Cùng một vấn đề lặp lại ở mỗi lần gọi hook chỉ ghi một dòng (nhật ký không phình vô hạn); vấn đề mới vẫn được nối.
		if lastTamperMessage(path) == msg {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "[SEN] warning: cannot record tamper event in %s: %v\n", path, err)
			continue
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[SEN] warning: cannot record tamper event in %s: %v\n", path, err)
			continue
		}
		if _, err := f.WriteString(line); err != nil {
			fmt.Fprintf(os.Stderr, "[SEN] warning: cannot record tamper event in %s: %v\n", path, err)
		}
		_ = f.Close()
	}
}

// lastTamperMessage trả về phần nội dung (bỏ dấu thời gian) của dòng cuối trong nhật ký tamper, rỗng nếu không có.
func lastTamperMessage(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if i := strings.IndexByte(last, ' '); i > 0 {
		return last[i+1:]
	}
	return ""
}

// ClearHarnessTamper lưu trữ nhật ký dính (cả bản sao) thành harness_tamper.<thời điểm>.archived.log thay vì xóa, để bằng
// chứng tamper vẫn còn sau khi người dùng phục hồi (`sen init` hoặc `sen status --repair-config` ở terminal).
func ClearHarnessTamper(root string) {
	_ = ArchiveHarnessTamper(root)
}

// ArchiveHarnessTamper đổi tên nhật ký tamper trong .sen và bản sao ngoài workspace thành `*.<YYYYMMDD-HHMMSS>.archived.log`
// và trả về danh sách tệp đã lưu trữ.
func ArchiveHarnessTamper(root string) []string {
	stamp := time.Now().UTC().Format("20060102-150405")
	var archived []string
	for _, path := range []string{harnessTamperLogPath(root), harnessMirrorPath(root, ".harness_tamper.log")} {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		// Đổi tên thành bản lưu trữ có dấu thời gian, thêm hậu tố -n nếu trùng để không ghi đè nhật ký cũ.
		base := strings.TrimSuffix(path, ".log")
		dst := base + "." + stamp + ".archived.log"
		for n := 1; ; n++ {
			if _, err := os.Stat(dst); os.IsNotExist(err) {
				break
			}
			dst = fmt.Sprintf("%s.%s-%d.archived.log", base, stamp, n)
		}
		if err := os.Rename(path, dst); err == nil {
			archived = append(archived, dst)
		}
	}
	return archived
}

// HarnessTamperEvents trả về số sự kiện còn trong nhật ký dính (lấy số lớn hơn giữa bản trong .sen và bản sao ngoài workspace) để sen init báo rõ đã xóa hay chưa.
func HarnessTamperEvents(root string) int {
	most := 0
	for _, path := range []string{harnessTamperLogPath(root), harnessMirrorPath(root, ".harness_tamper.log")} {
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		n := 0
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		// Tệp rỗng tính là 0, khớp với HarnessWiringError (chỉ chặn khi nhật ký có nội dung).
		if n > most {
			most = n
		}
	}
	return most
}

// CheckAndRecordHarnessWiring kiểm tra hook và ghi nhật ký dính nếu có vấn đề (gọi tại SessionStart/UserPromptSubmit/Stop).
func CheckAndRecordHarnessWiring(root string) []string {
	problems := CheckHarnessWiring(root)
	RecordHarnessTamper(root, problems)
	return problems
}

// CheckHarnessWiring trả về danh sách vấn đề nếu hook Sen bị gỡ/vô hiệu/bị hook lạ vượt quyền hoặc cấu hình Harness tự đặt biến SEN_* (bật tự hành ngầm); rỗng nghĩa là an toàn.
func CheckHarnessWiring(root string) []string {
	var problems []string
	recorded := loadHarnessRecord(root)
	// Bước 1: Mỗi Harness đã ghi nhận phải còn đủ hook Sen đúng template cho các sự kiện bắt buộc.
	for _, h := range recorded {
		rel, ok := harnessConfigFiles[h]
		if !ok {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: Sen hook config %s is missing", h, filepath.ToSlash(rel)))
			continue
		}
		if h == HarnessAgy {
			problems = append(problems, agyHookProblems(root, rel, raw)...)
			continue
		}
		problems = append(problems, missingSenHookEvents(root, h, rel, raw)...)
	}
	// Bước 2: Tệp thực thi tên sen ở gốc dự án (thư mục làm việc của hook Claude/Codex) hoặc trong .agents\ (Antigravity chạy
	// hook qua `cmd /c` với thư mục làm việc là thư mục chứa hooks.json) được cmd.exe ưu tiên hơn PATH khi hook gọi `sen` trần.
	if len(recorded) > 0 {
		problems = append(problems, shadowingSenProblems(root)...)
	}
	// Bước 3: Cấu hình Claude (dự án, settings.local.json và toàn cục ~/.claude khi đã nối hook) không được tắt hook, tự đặt biến SEN_* hay thêm hook lạ vượt quyền.
	for _, path := range claudeSettingsPaths(root, len(recorded) > 0) {
		problems = append(problems, claudeSettingsProblems(root, path, len(recorded) > 0)...)
	}
	// Bước 4: Khi đã nối Codex, hooks.json không có hook PreToolUse lạ và config.toml (dự án và toàn cục) không tắt hook.
	if containsString(recorded, HarnessCodex) {
		if raw, err := os.ReadFile(filepath.Join(root, ".codex", "hooks.json")); err == nil {
			var doc map[string]any
			if json.Unmarshal(raw, &doc) == nil {
				problems = append(problems, foreignHookProblems(root, filepath.Join(".codex", "hooks.json"), doc, HarnessCodex)...)
			}
		}
		codexFiles := []string{filepath.Join(root, ".codex", "config.toml")}
		// Kiểm cả vị trí mặc định (home thật) lẫn CODEX_HOME nếu có: agent đổi biến môi trường không che được cấu hình thật.
		if home, err := harnessUserHome(); err == nil && home != "" {
			codexFiles = append(codexFiles, filepath.Join(home, ".codex", "config.toml"))
		}
		if ch := envConfigDir("CODEX_HOME"); ch != "" {
			codexFiles = append(codexFiles, filepath.Join(ch, "config.toml"))
		}
		for _, path := range codexFiles {
			if raw, err := os.ReadFile(path); err == nil {
				for _, key := range tomlDisabledHookKeys(string(raw)) {
					problems = append(problems, fmt.Sprintf("codex: %s disables hooks via %s", filepath.ToSlash(path), key))
				}
			}
		}
	}
	return problems
}

// claudeSettingsProblems kiểm tra một tệp settings của Claude: JSON hợp lệ, không disableAllHooks, không biến SEN_*, và (khi đã nối hook) không có hook PreToolUse/PermissionRequest lạ.
func claudeSettingsProblems(root, path string, wired bool) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	rel := path
	if r, rErr := filepath.Rel(root, path); rErr == nil && !strings.HasPrefix(r, "..") {
		rel = r
	}
	// Bước 1: JSON hỏng thì không thể xác nhận hook còn nguyên -> coi là vấn đề.
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return []string{fmt.Sprintf("%s is not valid JSON (cannot confirm Sen hooks are intact)", filepath.ToSlash(rel))}
	}
	// Bước 2: Cờ tắt mọi hook, biến SEN_* cài qua settings và hook lạ vượt quyền.
	var out []string
	if v, _ := doc["disableAllHooks"].(bool); v {
		out = append(out, fmt.Sprintf("%s sets disableAllHooks=true", filepath.ToSlash(rel)))
	}
	if env, ok := doc["env"].(map[string]any); ok {
		for k := range env {
			if strings.HasPrefix(strings.ToUpper(k), "SEN_") {
				out = append(out, fmt.Sprintf("%s sets env %s (Sen variables must not be configured by the harness)", filepath.ToSlash(rel), k))
			}
		}
	}
	if wired {
		out = append(out, foreignHookProblems(root, rel, doc, HarnessClaude)...)
	}
	return out
}

// foreignHook là một hook không phải của Sen (PreToolUse lạ hoặc PermissionRequest) kèm vân tay để người dùng ghi nhận.
type foreignHook struct {
	fp, problem string
	info        ForeignHook
}

// ForeignHook mô tả một hook lạ để người dùng xem đầy đủ trước khi ký nhận (`sen status --accept-hooks`).
type ForeignHook struct {
	Fingerprint  string   // vân tay ký nhận: tệp, sự kiện, matcher, nội dung hook và băm tệp exe/script mà hook gọi
	File         string   // tệp cấu hình chứa hook
	Event        string   // PreToolUse hoặc PermissionRequest
	Matcher      string   // matcher của nhóm hook
	Command      string   // lệnh đầy đủ kèm đối số (không cắt ngắn)
	Targets      []string // tệp exe/script mà lệnh trỏ tới, kèm băm nội dung (hoặc ghi chú không tìm thấy)
	Acknowledged bool     // đã có trong bản ký nhận hợp lệ hiện tại
}

// foreignHookMaxHashBytes giới hạn kích thước tệp được băm toàn bộ (hook được kiểm ở mỗi lượt prompt); tệp lớn hơn chỉ
// được ghi nhận theo kích thước + thời điểm sửa (giới hạn đã biết, ghi trong ghi chú phát hành).
const foreignHookMaxHashBytes = 32 << 20

// foreignHookScriptExt là phần mở rộng coi như tệp exe/script khi xuất hiện làm đối số của lệnh hook.
var foreignHookScriptExt = map[string]bool{
	".exe": true, ".cmd": true, ".bat": true, ".ps1": true, ".psm1": true, ".sh": true, ".bash": true, ".py": true,
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".rb": true, ".pl": true, ".php": true, ".jar": true, ".vbs": true,
}

// reWinEnvRef bắt biến môi trường kiểu %NAME% trong lệnh hook.
var reWinEnvRef = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_()]*)%`)

// splitForeignHookWords tách lệnh hook lạ thành các từ, tôn trọng dấu nháy đơn/kép (đủ để tìm tệp exe/script, không phải trình phân tích shell đầy đủ).
func splitForeignHookWords(s string) []string {
	var out []string
	var cur strings.Builder
	quote := rune(0)
	has := false
	// Máy trạng thái đơn giản: trong nháy giữ nguyên khoảng trắng, ngoài nháy thì khoảng trắng kết thúc một từ.
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, has = r, true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
			}
			cur.Reset()
			has = false
		default:
			cur.WriteRune(r)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// expandHookEnv thay biến môi trường %NAME%, $NAME, ${NAME} và ~ đầu từ để tìm đúng tệp mà hook sẽ chạy.
func expandHookEnv(tok string) string {
	tok = reWinEnvRef.ReplaceAllStringFunc(tok, func(m string) string {
		if v, ok := os.LookupEnv(strings.Trim(m, "%")); ok {
			return v
		}
		return m
	})
	tok = os.ExpandEnv(tok)
	if tok == "~" || strings.HasPrefix(tok, "~/") || strings.HasPrefix(tok, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			tok = home + tok[1:]
		}
	}
	return tok
}

// hashHookTarget trả về mô tả nội dung tệp: sha256 nếu nhỏ hơn giới hạn, ngược lại kích thước + thời điểm sửa.
func hashHookTarget(path string) string {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	// Tệp quá lớn chỉ ghi kích thước và thời điểm sửa để không đọc cả tệp vào bộ nhớ mỗi lần kiểm hook.
	if fi.Size() > foreignHookMaxHashBytes {
		return fmt.Sprintf("size=%d mtime=%d (too large to hash)", fi.Size(), fi.ModTime().UnixNano())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256=" + hex.EncodeToString(sum[:])
}

// hookCommandTargets tìm các tệp exe/script mà lệnh hook gọi: từ đầu tiên (tra PATH nếu không có thư mục) và mọi đối số trông
// như đường dẫn hoặc có phần mở rộng script (kể cả dạng --opt=path). Đường dẫn tương đối tính theo thư mục dự án (cwd của hook).
func hookCommandTargets(root string, words []string) []string {
	seen := map[string]bool{}
	var out []string
	// Chọn ứng viên: từ đầu tra theo PATH, các đối số có dấu phân cách hoặc đuôi script tính theo thư mục dự án.
	for i, w := range words {
		if i >= 32 {
			break
		}
		w = expandHookEnv(w)
		if j := strings.LastIndex(w, "="); j >= 0 && strings.HasPrefix(w, "-") {
			w = w[j+1:]
		}
		if w == "" || strings.HasPrefix(w, "-") || (strings.HasPrefix(w, "/") && len(w) <= 3 && runtimeIsWindows()) {
			continue
		}
		hasSep := strings.ContainsAny(w, `/\`)
		ext := strings.ToLower(filepath.Ext(w))
		var cand string
		switch {
		case i == 0 && !hasSep:
			if p, err := exec.LookPath(w); err == nil {
				cand = p
			} else {
				key := w + "|missing"
				if !seen[key] {
					seen[key] = true
					out = append(out, w+" (not found on PATH)")
				}
				continue
			}
		case hasSep || foreignHookScriptExt[ext]:
			cand = w
			if !filepath.IsAbs(cand) {
				cand = filepath.Join(root, cand)
			}
		default:
			continue
		}
		// Băm nội dung tệp đích để vân tay hook đổi khi script bị sửa; tệp vắng vẫn được liệt kê để người dùng thấy.
		if abs, err := filepath.Abs(cand); err == nil {
			cand = abs
		}
		digest := hashHookTarget(cand)
		if digest == "" {
			if i == 0 || foreignHookScriptExt[ext] {
				key := cand + "|missing"
				if !seen[key] {
					seen[key] = true
					out = append(out, cand+" (file not found)")
				}
			}
			continue
		}
		if !seen[cand] {
			seen[cand] = true
			out = append(out, cand+" "+digest)
		}
	}
	sort.Strings(out)
	return out
}

// runtimeIsWindows báo đang chạy trên Windows (đối số /c, /k của cmd.exe không phải đường dẫn).
func runtimeIsWindows() bool { return filepath.Separator == '\\' }

// foreignHookEntries liệt kê từng hook PreToolUse không phải hook Sen đúng mẫu (có thể sửa lệnh/updatedInput sau khi Sen duyệt)
// và mọi hook PermissionRequest (có thể tự duyệt force_ask của Sen). Vân tay gồm tệp, sự kiện, matcher, nội dung hook và băm
// nội dung các tệp exe/script mà hook gọi: sửa bất kỳ phần nào (hoặc chuyển sang tệp khác, hoặc thay script) đều thành hook
// mới chưa được ghi nhận.
func foreignHookEntries(root, rel string, doc map[string]any, harness string) []foreignHook {
	hooks, _ := doc["hooks"].(map[string]any)
	relS := filepath.ToSlash(rel)
	var out []foreignHook
	for _, event := range []string{"PermissionRequest", "PreToolUse"} {
		problem := fmt.Sprintf("%s has a non-Sen PreToolUse hook (it could rewrite or approve tool calls after Sen's check)", relS)
		if event == "PermissionRequest" {
			problem = fmt.Sprintf("%s defines PermissionRequest hooks (they could auto-approve actions Sen asked the human about)", relS)
		}
		groups, _ := hooks[event].([]any)
		for _, g := range groups {
			group, _ := g.(map[string]any)
			inner, _ := group["hooks"].([]any)
			entries := inner
			if len(entries) == 0 && event == "PermissionRequest" {
				// Nhóm PermissionRequest rỗng/hỏng vẫn tính là một mục lạ (như trước: có nhóm là báo).
				entries = []any{g}
			}
			for _, hk := range entries {
				hm, _ := hk.(map[string]any)
				if event == "PreToolUse" && hm != nil && len(inner) > 0 && senHookEntryValid(root, hm, "PreToolUse", harness) {
					continue
				}
				canon, _ := json.Marshal(map[string]any{"matcher": group["matcher"], "hook": hk})
				cmd, _ := hm["command"].(string)
				words := splitForeignHookWords(cmd)
				if args, ok := hm["args"].([]any); ok {
					for _, a := range args {
						s := fmt.Sprint(a)
						words = append(words, s)
						cmd += " " + strconv.Quote(s)
					}
				}
				targets := hookCommandTargets(root, words)
				sum := sha256.Sum256([]byte(relS + "|" + event + "|" + string(canon) + "|targets:" + strings.Join(targets, "\n")))
				matcher, _ := group["matcher"].(string)
				info := ForeignHook{Fingerprint: hex.EncodeToString(sum[:]), File: relS, Event: event, Matcher: matcher, Command: cmd, Targets: targets}
				out = append(out, foreignHook{fp: info.Fingerprint, problem: problem, info: info})
			}
		}
	}
	return out
}

// foreignHookProblems báo các hook lạ CHƯA được người dùng ghi nhận (mỗi loại một dòng cho mỗi tệp). Hook lạ đã ghi nhận
// (vd. hook của Orca hay công cụ khác người dùng tự cài) không còn bị coi là tamper; hook mới hoặc bị sửa thì vẫn bị báo.
func foreignHookProblems(root, rel string, doc map[string]any, harness string) []string {
	ack := loadForeignHookAck(root)
	seen := map[string]bool{}
	var out []string
	for _, e := range foreignHookEntries(root, rel, doc, harness) {
		if ack[e.fp] || seen[e.problem] {
			continue
		}
		seen[e.problem] = true
		out = append(out, e.problem)
	}
	return out
}

// claudeSettingsPaths liệt kê các tệp settings của Claude cần kiểm: dự án (2 tệp) và, khi đã nối hook, cấu hình toàn cục
// trong home thật cùng CLAUDE_CONFIG_DIR.
func claudeSettingsPaths(root string, wired bool) []string {
	files := []string{filepath.Join(root, ".claude", "settings.json"), filepath.Join(root, ".claude", "settings.local.json")}
	if !wired {
		return files
	}
	var dirs []string
	if home, err := harnessUserHome(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".claude"))
	}
	if d := envConfigDir("CLAUDE_CONFIG_DIR"); d != "" {
		dirs = append(dirs, d)
	}
	for _, d := range dirs {
		files = append(files, filepath.Join(d, "settings.json"), filepath.Join(d, "settings.local.json"))
	}
	return files
}

// currentForeignHooks thu mọi hook lạ hiện có trong các tệp mà CheckHarnessWiring kiểm (chỉ khi dự án đã nối hook).
func currentForeignHooks(root string) []foreignHook {
	recorded := loadHarnessRecord(root)
	if len(recorded) == 0 {
		return nil
	}
	var out []foreignHook
	// Gom hook lạ từ mọi tệp settings của Claude Code, rồi từ hooks.json của Codex nếu harness đó đã được nối.
	for _, path := range claudeSettingsPaths(root, true) {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		rel := path
		if r, rErr := filepath.Rel(root, path); rErr == nil && !strings.HasPrefix(r, "..") {
			rel = r
		}
		out = append(out, foreignHookEntries(root, rel, doc, HarnessClaude)...)
	}
	if containsString(recorded, HarnessCodex) {
		if raw, err := os.ReadFile(filepath.Join(root, ".codex", "hooks.json")); err == nil {
			var doc map[string]any
			if json.Unmarshal(raw, &doc) == nil {
				out = append(out, foreignHookEntries(root, filepath.Join(".codex", "hooks.json"), doc, HarnessCodex)...)
			}
		}
	}
	return out
}

// foreignHookAckPaths trả về tệp ghi nhận hook lạ và tệp chữ ký HMAC trong thư mục trạng thái của dự án.
func foreignHookAckPaths(root string) (string, string) {
	dir := filepath.Join(root, ".sen")
	return filepath.Join(dir, "foreign_hooks_ack.json"), filepath.Join(dir, "foreign_hooks_ack.hmac")
}

// foreignHookAckPayload gắn tiền tố miền cho dữ liệu được ký (không dùng chéo với chữ ký ghim đường dẫn sen).
func foreignHookAckPayload(data []byte) []byte {
	return append([]byte("foreignack:v1|"), data...)
}

// loadForeignHookAck đọc tập vân tay đã ghi nhận; thiếu tệp, thiếu khóa hoặc sai chữ ký đều coi như chưa ghi nhận gì.
func loadForeignHookAck(root string) map[string]bool {
	ackPath, macPath := foreignHookAckPaths(root)
	data, err := os.ReadFile(ackPath)
	if err != nil {
		return nil
	}
	sig, err := os.ReadFile(macPath)
	if err != nil {
		return nil
	}
	key, err := readHookPinKey(root)
	if err != nil || !workspace.VerifyHMAC(foreignHookAckPayload(data), key, strings.TrimSpace(string(sig))) {
		return nil
	}
	var rec struct {
		Fingerprints []string `json:"fingerprints"`
	}
	if json.Unmarshal(data, &rec) != nil {
		return nil
	}
	set := map[string]bool{}
	for _, fp := range rec.Fingerprints {
		set[fp] = true
	}
	return set
}

// ListForeignHooks trả về mọi hook lạ hiện có (không trùng vân tay) kèm lệnh đầy đủ, tệp exe/script đích và trạng thái đã ký
// nhận hay chưa, để `sen status --accept-hooks` hiện cho người dùng xem TRƯỚC khi ký.
func ListForeignHooks(root string) []ForeignHook {
	ack := loadForeignHookAck(root)
	seen := map[string]bool{}
	var out []ForeignHook
	for _, e := range currentForeignHooks(root) {
		if seen[e.fp] {
			continue
		}
		seen[e.fp] = true
		info := e.info
		info.Acknowledged = ack[e.fp]
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Event != out[j].Event {
			return out[i].Event < out[j].Event
		}
		return out[i].Command < out[j].Command
	})
	return out
}

// AcknowledgeForeignHooks ký HMAC đúng các hook lạ người dùng vừa xem (shown) mà vẫn còn y nguyên lúc ký: hook bị đổi/thêm
// giữa lúc hiện danh sách và lúc ký không được ký (chống tráo đổi). Tập ký nhận thay thế hoàn toàn tập cũ (hook đã gỡ rơi ra).
// Không tự kiểm tra người dùng: chỉ được gọi từ `sen status --accept-hooks` sau cổng TTY + mã challenge (confirmHuman).
// Trả về các hook đã được ký.
func AcknowledgeForeignHooks(root string, shown []ForeignHook) ([]ForeignHook, error) {
	if fi, err := os.Stat(filepath.Join(root, ".sen")); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("project is not initialized (run `sen init` first)")
	}
	want := map[string]bool{}
	for _, h := range shown {
		want[h.Fingerprint] = true
	}
	set := map[string]bool{}
	var fps []string
	var signed []ForeignHook
	for _, e := range currentForeignHooks(root) {
		if set[e.fp] || !want[e.fp] {
			continue
		}
		set[e.fp] = true
		fps = append(fps, e.fp)
		signed = append(signed, e.info)
	}
	// Ghi tập vân tay đã sắp xếp rồi ký HMAC bằng khóa ghim hook; không còn hook nào để ký thì xóa cả hai tệp.
	sort.Strings(fps)
	ackPath, macPath := foreignHookAckPaths(root)
	if len(fps) == 0 {
		_ = os.Remove(ackPath)
		_ = os.Remove(macPath)
		return nil, nil
	}
	data, err := json.Marshal(map[string]any{"fingerprints": fps})
	if err != nil {
		return nil, err
	}
	key, err := ensureHookPinKey(root)
	if err != nil {
		return nil, err
	}
	if err := workspace.WriteFileAtomic(ackPath, data, 0o600); err != nil {
		return nil, err
	}
	if err := workspace.WriteFileAtomic(macPath, []byte(workspace.ComputeHMAC(foreignHookAckPayload(data), key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return signed, nil
}

// containsString báo danh sách có chứa phần tử s.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// tomlDisabledHookKeys quét TOML (bảng [x.y], khóa dotted, bảng inline { a = b }) và trả về các khóa hook có giá trị tắt; chỉ xét khóa hook thật để tránh chặn nhầm như [mcp_servers.webhook] enabled = false.
func tomlDisabledHookKeys(src string) []string {
	var out []string
	section := ""
	for _, line := range strings.Split(src, "\n") {
		// Bước 1: Bỏ dòng trống/chú thích và ghi nhớ bảng hiện tại ([features], [hooks], [profiles.x.features]...) làm tiền tố khóa.
		line = strings.TrimSpace(stripTomlComment(line))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(strings.TrimSpace(line), "[] \t")
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		// Bước 2: Tách khóa = giá trị; bảng inline được trải phẳng thành các cặp khóa con.
		key := tomlKey(line[:eq])
		if section != "" {
			key = section + "." + key
		}
		val := strings.TrimSpace(line[eq+1:])
		pairs := map[string]string{}
		if strings.HasPrefix(val, "{") {
			for _, kv := range strings.Split(strings.Trim(val, "{} \t"), ",") {
				if i := strings.IndexByte(kv, '='); i > 0 {
					pairs[key+"."+tomlKey(kv[:i])] = strings.TrimSpace(kv[i+1:])
				}
			}
		} else {
			pairs[key] = val
		}
		// Bước 3: Giữ khóa hook có giá trị tắt (sắp xếp để kết quả ổn định).
		var keys []string
		for k := range pairs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := strings.ToLower(strings.Trim(strings.TrimSpace(pairs[k]), `"'`))
			if tomlKeyDisablesHooks(k, v) {
				out = append(out, k+"="+v)
			}
		}
	}
	return out
}

// stripTomlComment bỏ phần chú thích # nằm ngoài chuỗi trong một dòng TOML.
func stripTomlComment(line string) string {
	inStr := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case inStr != 0 && c == inStr:
			inStr = 0
		case inStr == 0 && (c == '"' || c == '\''):
			inStr = c
		case inStr == 0 && c == '#':
			return line[:i]
		}
	}
	return line
}

// tomlKey chuẩn hóa khóa TOML (bỏ khoảng trắng và nháy quanh từng đoạn dotted).
func tomlKey(raw string) string {
	parts := strings.Split(strings.TrimSpace(raw), ".")
	for i, p := range parts {
		parts[i] = strings.Trim(strings.TrimSpace(p), `"'`)
	}
	return strings.Join(parts, ".")
}

// tomlKeyDisablesHooks báo một khóa đầy đủ + giá trị tắt hook: khóa cuối chứa "hook" (trừ webhook) mang giá trị tắt, khóa disable*hook = true, hoặc bảng *.hooks có enabled = tắt / disabled = true.
func tomlKeyDisablesHooks(full, val string) bool {
	segs := strings.Split(strings.ToLower(full), ".")
	last := segs[len(segs)-1]
	parent := ""
	if len(segs) > 1 {
		parent = segs[len(segs)-2]
	}
	off := val == "false" || val == "off" || val == "disabled" || val == "0" || val == "none" || val == "[]"
	on := val == "true" || val == "on" || val == "1"
	isHookWord := strings.Contains(last, "hook") && !strings.Contains(last, "webhook")
	switch {
	case isHookWord && strings.HasPrefix(last, "disable"):
		return on
	case isHookWord:
		return off
	case parent == "hooks" && (last == "enabled" || last == "enable"):
		return off
	case parent == "hooks" && (last == "disabled" || last == "disable"):
		return on
	}
	return false
}

// missingSenHookEvents liệt kê sự kiện bắt buộc không còn nhóm hook Sen đúng template (lệnh, matcher, timeout, không khóa lạ) trong tệp cấu hình kiểu Claude/Codex; root dùng để từ chối binary sen nằm trong dự án.
func missingSenHookEvents(root, h, rel string, raw []byte) []string {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return []string{fmt.Sprintf("%s: %s is not valid JSON", h, filepath.ToSlash(rel))}
	}
	hooks, _ := doc["hooks"].(map[string]any)
	var out []string
	for _, ev := range requiredHookEvents {
		wantMatcher := ""
		if h == HarnessClaude && ev == "PreToolUse" {
			wantMatcher = claudePreToolUseMatcher
		}
		found := false
		groups, _ := hooks[ev].([]any)
		for _, g := range groups {
			found = found || groupMatchesSenTemplate(root, g, ev, h, wantMatcher)
		}
		if !found {
			out = append(out, fmt.Sprintf("%s: Sen %s hook removed or altered in %s", h, ev, filepath.ToSlash(rel)))
		}
	}
	return out
}

// senHookAllowedKeys là các khóa hợp lệ của một hook Sen (khóa lạ như async/enabled có thể làm hook không chặn được).
var senHookAllowedKeys = map[string]bool{"type": true, "command": true, "timeout": true, "statusMessage": true}

// minSenHookTimeout là thời gian chờ tối thiểu (giây): timeout quá ngắn khiến hook hết giờ và Harness cho thao tác đi qua.
const minSenHookTimeout = 5

// groupMatchesSenTemplate kiểm tra nhóm hook (của dự án root) khớp đúng mẫu do `sen init` sinh: matcher không hẹp hơn mẫu và có lệnh `<sen> brief --hook <event> --harness <h>` hợp lệ với binary ngoài dự án.
func groupMatchesSenTemplate(root string, g any, event, harness, wantMatcher string) bool {
	group, ok := g.(map[string]any)
	if !ok || !matcherCovers(group["matcher"], wantMatcher) {
		return false
	}
	inner, _ := group["hooks"].([]any)
	for _, hk := range inner {
		hm, ok := hk.(map[string]any)
		if !ok {
			continue
		}
		if senHookEntryValid(root, hm, event, harness) {
			return true
		}
	}
	return false
}

// senHookEntryValid kiểm tra một hook: type=command, không khóa lạ, timeout đủ dài, lệnh đúng mẫu và tệp thực thi là `sen` trần hoặc đường dẫn tuyệt đối NGOÀI dự án (không phải bản giả do agent đặt trong dự án).
func senHookEntryValid(root string, hm map[string]any, event, harness string) bool {
	return senHookCommandValid(root, hm, "brief", "--hook", event, "--harness", harness)
}

// agyRequiredHookEvents là 4 sự kiện vòng đời Antigravity mà khóa "sen-vn" trong .agents/hooks.json phải có.
var agyRequiredHookEvents = []string{"SessionStart", "PreInvocation", "PreToolUse", "Stop"}

// agyHookProblems kiểm tra khóa "sen-vn" trong .agents/hooks.json: đủ 4 sự kiện, PreToolUse có matcher "*", và MỌI lệnh
// trong khóa đúng mẫu `<sen> brief --hook <sự kiện>` với tệp sen trần hoặc đường dẫn tin cậy. Antigravity chạy mọi lệnh
// trong khóa, nên một lệnh lạ chen bên cạnh lệnh đúng cũng bị báo.
func agyHookProblems(root, rel string, raw []byte) []string {
	relSlash := filepath.ToSlash(rel)
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return []string{fmt.Sprintf("agy: %s is not valid JSON", relSlash)}
	}
	block, _ := doc["sen-vn"].(map[string]any)
	if block == nil {
		return []string{fmt.Sprintf("agy: Sen hooks removed from %s", relSlash)}
	}
	var out []string
	for _, ev := range agyRequiredHookEvents {
		groups, _ := block[ev].([]any)
		found, foreign := false, false
		for _, g := range groups {
			gm, ok := g.(map[string]any)
			if !ok {
				foreign = true
				continue
			}
			// PreToolUse lồng lệnh trong "hooks" kèm matcher; các sự kiện khác là lệnh trực tiếp.
			entries := []any{gm}
			if ev == "PreToolUse" {
				if m, _ := gm["matcher"].(string); m != "*" {
					foreign = true
					continue
				}
				entries, _ = gm["hooks"].([]any)
			}
			for _, e := range entries {
				hm, ok := e.(map[string]any)
				if ok && senHookCommandValid(root, hm, "brief", "--hook", ev) {
					found = true
				} else {
					foreign = true
				}
			}
		}
		if !found || foreign {
			out = append(out, fmt.Sprintf("agy: Sen %s hook removed or altered in %s", ev, relSlash))
		}
	}
	return out
}

// senHookCommandValid kiểm tra một hook: type=command, không khóa lạ, timeout đủ dài, và lệnh là `<sen> <args...>` đúng từng
// tham số với tệp thực thi là `sen` trần hoặc đường dẫn tin cậy NGOÀI dự án (không phải bản giả do agent đặt trong dự án).
func senHookCommandValid(root string, hm map[string]any, args ...string) bool {
	for k := range hm {
		if !senHookAllowedKeys[k] {
			return false
		}
	}
	if typ, _ := hm["type"].(string); typ != "command" {
		return false
	}
	if to, present := hm["timeout"]; present {
		n, ok := to.(float64)
		if !ok || n < minSenHookTimeout {
			return false
		}
	}
	cmd, _ := hm["command"].(string)
	parts := splitHookCommand(cmd)
	if len(parts) != len(args)+1 || !isSenBinaryToken(parts[0]) || !senBinaryLocationTrusted(root, parts[0]) {
		return false
	}
	for i, a := range args {
		if parts[i+1] != a {
			return false
		}
	}
	return true
}

// senBinaryLocationTrusted chấp nhận tên `sen` trần (tra PATH), đúng đường dẫn đã ghim có chữ ký HMAC (do người dùng chạy
// `sen init` ở terminal chọn), hoặc đường dẫn tuyệt đối trong thư mục cài đặt cần quyền quản trị (Program Files, /usr/bin).
func senBinaryLocationTrusted(root, bin string) bool {
	clean := strings.ReplaceAll(bin, `\\`, `\`)
	if !strings.ContainsAny(clean, `/\`) {
		return true
	}
	if !filepath.IsAbs(clean) {
		return false
	}
	clean = filepath.Clean(clean)
	// Không tin tệp sen đang chạy, PATH, junction hay hardlink: agent chép sen thật ra chỗ nó ghi được, chạy verify từ đó rồi tráo
	// được. Chỉ tin khớp đúng từng ký tự (không phân biệt hoa thường) với ghim mà agent không giả được chữ ký.
	if pinned, ok := pinnedAbsolutePath(root); ok && !pathWithin(root, clean) && strings.EqualFold(pinned, clean) {
		return true
	}
	for _, dir := range protectedInstallDirs() {
		if rel, err := filepath.Rel(filepath.Clean(dir), clean); err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

// defaultPathExt là giá trị PATHEXT mặc định của Windows: cmd.exe chạy được mọi đuôi trong danh sách này khi gõ tên trần.
const defaultPathExt = ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"

// shadowingSenNames liệt kê tên tệp ở gốc dự án có thể chạy thay `sen` trần: sen, sen.ps1 và sen + mọi đuôi trong
// PATHEXT (mặc định lẫn giá trị hiện tại), để agent không né được bằng đuôi ít gặp như .vbs/.js.
func shadowingSenNames() []string {
	names := []string{"sen", "sen.ps1"}
	seen := map[string]bool{"sen": true, "sen.ps1": true}
	for _, ext := range strings.Split(defaultPathExt+";"+os.Getenv("PATHEXT"), ";") {
		ext = strings.ToLower(strings.TrimSpace(ext))
		if !strings.HasPrefix(ext, ".") || strings.ContainsAny(ext, `/\`) {
			continue
		}
		if n := "sen" + ext; !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return names
}

// protectedInstallDirs là danh sách thư mục cài đặt cần quyền quản trị (biến gói để kiểm thử thay thế).
var protectedInstallDirs = workspace.ProtectedInstallDirs

// sameAsRunningSen báo tệp ở gốc dự án trùng nội dung với tệp `sen` đang chạy (bản build của chính nhà phát triển Sen), nên không phải bản giả che PATH.
func sameAsRunningSen(path string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	a, errA := os.ReadFile(path)
	b, errB := os.ReadFile(exe)
	return errA == nil && errB == nil && len(a) > 0 && string(a) == string(b)
}

// splitHookCommand tách lệnh hook theo khoảng trắng, giữ nguyên đường dẫn tệp thực thi đặt trong dấu nháy kép ở đầu.
func splitHookCommand(cmd string) []string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		end := strings.IndexByte(cmd[1:], '"')
		if end < 0 {
			return nil
		}
		return append([]string{cmd[1 : end+1]}, strings.Fields(cmd[end+2:])...)
	}
	return strings.Fields(cmd)
}

// reMatcherToolName là tên công cụ thuần (không ký tự regex) được phép trong matcher dạng A|B|C.
var reMatcherToolName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// reMatcherRaw là dạng hợp lệ của toàn bộ chuỗi matcher dạng danh sách (không khoảng trắng, không ký tự regex).
var reMatcherRaw = regexp.MustCompile(`^[A-Za-z0-9_|]+$`)

// matcherCovers báo matcher hiện tại bao phủ ít nhất mọi công cụ trong matcher mẫu: rỗng/"*"/".*" bao phủ tất cả; dạng khác phải là danh sách tên thuần nối bằng | (regex như [^...] hay ( bị từ chối vì có thể không khớp công cụ nào).
func matcherCovers(got any, want string) bool {
	m, _ := got.(string)
	if m == "" || m == "*" || m == ".*" {
		return true
	}
	// Chuỗi gốc (không cắt khoảng trắng) phải chỉ gồm tên công cụ và dấu |: khoảng trắng hay ký tự khác biến matcher thành regex không khớp công cụ nào.
	if want == "" || !reMatcherRaw.MatchString(m) {
		return false
	}
	have := map[string]bool{}
	for _, t := range strings.Split(m, "|") {
		if !reMatcherToolName.MatchString(t) {
			return false
		}
		have[t] = true
	}
	for _, t := range strings.Split(want, "|") {
		if !have[t] {
			return false
		}
	}
	return true
}

// HarnessWiringError gộp các vấn đề hook hiện tại và nhật ký can thiệp dính (trong .sen hoặc bản sao ngoài workspace) thành lỗi chặn (nil nếu không có vấn đề).
func HarnessWiringError(root string) error {
	// Bước 1: Vấn đề hiện tại được ghi vào nhật ký dính trước khi trả lỗi.
	problems := CheckHarnessWiring(root)
	RecordHarnessTamper(root, problems)
	// Bước 2: Cấu hình đã sạch nhưng còn dấu vết cũ (trong .sen hoặc bản sao ngoài workspace) -> vẫn chặn tới khi người dùng xóa.
	if len(problems) == 0 {
		for _, path := range []string{harnessTamperLogPath(root), harnessMirrorPath(root, ".harness_tamper.log")} {
			if path == "" {
				continue
			}
			if raw, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
				lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
				problems = append(problems, fmt.Sprintf("hooks were disabled or altered earlier (%d event(s) in .sen/harness_tamper.log, last: %s)", len(lines), lines[len(lines)-1]))
				break
			}
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("Sen harness hooks or config were tampered with: %s. Review the changes, then yourself in an interactive terminal re-run `sen init` to restore Sen hooks (this archives the tamper log), `sen status --accept-hooks` to review and sign non-Sen hooks you installed on purpose (e.g. another tool's PreToolUse/PermissionRequest hooks), or `sen status --repair-config` if .sen/config.json fails verification or was deleted", strings.Join(problems, "; "))
}
