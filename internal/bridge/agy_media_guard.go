// Tệp agy_media_guard.go kiểm soát quyết định ghi tệp theo chế độ --express và bảo vệ tư liệu gốc trước lệnh ffmpeg/magick.
package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/autonomy"
	"github.com/developerfs0110/Sen-VN/internal/ssds"
	"github.com/developerfs0110/Sen-VN/internal/storage"
	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// expressTriggerPhrases liệt kê các cụm từ ủy quyền tự hành (tiếng Việt và tiếng Anh) từ câu nhắc của người dùng.
var expressTriggerPhrases = []string{
	"làm luôn đi",
	"lam luon di",
	"just do it",
	"chạy thẳng",
	"chay thang",
	"tự làm hết",
	"tu lam het",
	"toàn quyền",
	"toan quyen",
	"full quyền",
	"full quyen",
	"tất cả quyền",
	"tat ca quyen",
	"đừng xin quyền",
	"dung xin quyen",
	"không cần hỏi",
	"khong can hoi",
	"go ahead",
	"full autonomy",
}

// expressNegationTokens liệt kê các từ phủ định đứng trước cụm từ ủy quyền khiến --express không được kích hoạt nhầm.
var expressNegationTokens = []string{
	"đừng", "dung", "không", "khong", "khoan", "chưa", "chua", "cấm", "cam",
	"don't", "dont", "do not", "never", "not", "stop",
}

// ffmpegValueFlags liệt kê các cờ nhận đối số đi kèm trong câu lệnh ffmpeg để phân biệt tệp đầu ra ở cuối lệnh.
var ffmpegValueFlags = map[string]bool{
	"-i": true, "-vf": true, "-af": true, "-filter_complex": true, "-lavfi": true,
	"-c": true, "-c:v": true, "-c:a": true, "-c:s": true, "-vcodec": true, "-acodec": true,
	"-b:v": true, "-b:a": true, "-preset": true, "-crf": true, "-pix_fmt": true,
	"-map": true, "-r": true, "-s": true, "-t": true, "-ss": true, "-to": true,
	"-f": true, "-loglevel": true, "-v": true, "-threads": true, "-metadata": true, "-ar": true, "-ac": true,
	"-movflags": true, "-bsf:v": true, "-bsf:a": true, "-profile:v": true, "-level": true,
	"-g": true, "-bf": true, "-rc": true, "-cq": true, "-qp": true, "-tune": true, "-tag:v": true,
}

// ContainsExpressPhrase kiểm tra không phân biệt hoa thường xem người dùng có ủy quyền chạy tự hành (--express) hay không (chống câu phủ định).
func ContainsExpressPhrase(input string) bool {
	lower := strings.ToLower(input)
	for _, phrase := range expressTriggerPhrases {
		idx := strings.Index(lower, phrase)
		if idx < 0 {
			continue
		}
		prefixStart := idx - 32
		if prefixStart < 0 {
			prefixStart = 0
		}
		prefix := " " + lower[prefixStart:idx] + " "
		negated := false
		for _, neg := range expressNegationTokens {
			if strings.Contains(prefix, " "+neg+" ") || strings.HasSuffix(strings.TrimSpace(prefix), neg) {
				negated = true
				break
			}
		}
		if !negated {
			return true
		}
	}
	return false
}

// isAllowedHarnessArtifactPath kiểm tra đường dẫn đích có nằm hoàn toàn bên trong thư mục artifact nội bộ của Antigravity (~/.gemini/antigravity/brain/) và không chạm .sen/.
func isAllowedHarnessArtifactPath(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return false
	}
	cleanTarget := filepath.Clean(trimmed)
	slashLower := strings.ToLower(filepath.ToSlash(cleanTarget))
	if strings.Contains(slashLower, "/.sen/") || strings.HasSuffix(slashLower, "/.sen") {
		return false
	}
	// Đối chiếu đường dẫn đích với từng gốc brain/ hợp lệ (cùng ổ đĩa trên Windows) và chặn mọi chặng symlink/junction.
	allowedRoots := []string{
		filepath.Clean(filepath.Join(home, ".gemini", "antigravity", "brain")),
		filepath.Clean(filepath.Join(home, ".gemini", "antigravity-cli", "brain")),
	}
	for _, base := range allowedRoots {
		rel, rErr := filepath.Rel(base, cleanTarget)
		if rErr != nil {
			continue
		}
		if runtime.GOOS == "windows" {
			if !strings.EqualFold(filepath.VolumeName(base), filepath.VolumeName(cleanTarget)) {
				continue
			}
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash != "." && relSlash != ".." && !strings.HasPrefix(relSlash, "../") {
			if hasSymlinkOrJunctionInPath(base, relSlash) {
				return false
			}
			return true
		}
	}
	return false
}

// hasSymlinkOrJunctionInPath kiểm tra từng chặng con bên dưới gốc artifact bằng os.Lstat để chặn thoát ra ngoài qua symlink/junction.
func hasSymlinkOrJunctionInPath(base, relSlash string) bool {
	if info, err := os.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
			return true
		}
	}
	cur := base
	for _, part := range strings.Split(relSlash, "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return false
		}
		if err != nil {
			return true
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
			return true
		}
	}
	return false
}

// evaluateWriteToolDecision áp dụng tường lửa pha SSDS, chống vượt ranh giới dự án con, khóa .sen/, khóa test/raw và kiểm soát --express.
func evaluateWriteToolDecision(st *storage.Store, root, toolName string, args map[string]any, stdout io.Writer) error {
	// Bước 1: Chuẩn hóa đường dẫn mục tiêu (gồm cả notebook_path của NotebookEdit), chặn ghi vào .sen/ hoặc vượt ranh giới dự án con.
	rawPath := extractStringArg(args, "Path", "TargetFile", "file_path", "path", "notebook_path")
	if rawPath == "" {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if isAllowedHarnessArtifactPath(rawPath) {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	rel, err := workspace.NormalizeRelPath(root, rawPath)
	if err != nil {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   fmt.Sprintf("Blocked by Sen (fail-closed): target path %q is invalid or escapes workspace root (%v).", rawPath, err),
		})
	}
	lowerRel := strings.ToLower(rel)
	if lowerRel == ".sen" || strings.HasPrefix(lowerRel, ".sen/") {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   "Protected .sen/ ledger cannot be edited by agent tools.",
		})
	}
	if subErr := workspace.CheckNoSubprojectCrossing(root, rel); subErr != nil {
		return writeJSON(stdout, map[string]any{"decision": "deny", "reason": subErr.Error()})
	}
	if st == nil {
		if workspace.IsSoftwareSourceOrManifestPath(rel) {
			return writeJSON(stdout, map[string]any{
				"decision": "deny",
				"reason":   "SSDS Mandatory Activation (SEN-STD-SDLC-001 §3.1): Software file write blocked because SSDS lifecycle is not initialized for this project. Run 'sen sdlc classify' and present the SSDS Workflow Declaration first.",
			})
		}
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	// Bước 2: Xác thực cấu hình HMAC, khóa tài sản bất biến (test/raw media) và thực thi tường lửa pha SSDS.
	expressMode, _, tampered := ReadVerifiedRuntimeConfig(root)
	if tampered {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   ".sen/config.json integrity hash mismatch (tampering detected); restore valid config via `sen init`.",
		})
	}
	openTask := findOpenTask(st)
	if lockedReason := checkLockedAssetReason(st, root, rel, openTask); lockedReason != "" {
		return writeJSON(stdout, map[string]any{"decision": "deny", "reason": lockedReason})
	}
	proj, _ := st.GetSSDSProject()
	workflowTier := ""
	if proj != nil {
		workflowTier = proj.WorkflowTier
		if fwErr := ssds.CheckWriteFirewall(st, root, rel); fwErr != nil {
			return writeJSON(stdout, map[string]any{"decision": "deny", "reason": fwErr.Error()})
		}
		if proj.CurrentPhase == "P5" && workspace.IsSoftwareSourceOrManifestPath(rel) {
			if preErr := ssds.CanBeginImplementationTask(st, root); preErr != nil {
				return writeJSON(stdout, map[string]any{"decision": "deny", "reason": preErr.Error()})
			}
		}
		isCritNoTask, _ := workspace.IsDestructiveOrCriticalFile(root, rel)
		if openTask == nil && !workspace.IsSoftwareSourceOrManifestPath(rel) && toolName != "delete_file" && !isHardSecretOrRawFile(rel) && !isCritNoTask {
			if snaps, sErr := st.GetSnapshots(workspace.BaselineTaskID); sErr == nil && len(snaps) > 0 {
				_ = workspace.AdvanceBaseline(st, root, []string{rel})
			}
			return writeJSON(stdout, map[string]any{"decision": "allow"})
		}
	}

	// Bước 3: Kiểm tra phạm vi scope_files của task OPEN và áp dụng quyết định rủi ro/tự hành cuối cùng.
	if openTask == nil {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   "No active SEN task. Run sen intake and sen begin first.",
		})
	}
	if !isFileInTaskScope(root, rel, openTask.ScopeFiles) {
		return writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   fmt.Sprintf("File %q is outside active OPEN task %q scope_files %v.", rel, openTask.ID, openTask.ScopeFiles),
		})
	}
	return decideRiskOrExpressApproval(st, root, rel, toolName, openTask, expressMode, workflowTier, stdout)
}

// decideRiskOrExpressApproval tự động cho phép sửa tệp thường trong WF_FAST/express, chỉ miễn hỏi lại sau khi tệp/task thực sự đã được người dùng duyệt và thay đổi trên đĩa, và luôn phanh cứng ở WF_CRITICAL, xóa tệp hoặc tệp bí mật/tư liệu gốc.
func decideRiskOrExpressApproval(st *storage.Store, root, rel, toolName string, openTask *storage.Task, expressMode bool, workflowTier string, stdout io.Writer) error {
	isCrit, critReason := workspace.IsDestructiveOrCriticalFile(root, rel)
	hasDelete := workspace.TaskAllowsDelete(root, openTask.ID) || toolName == "delete_file"

	// Bước 1: Phanh cứng tuyệt đối ở WF_CRITICAL, thao tác xóa tệp hoặc tệp bí mật/tư liệu gốc không thể bỏ qua.
	if strings.EqualFold(workflowTier, "WF_CRITICAL") && (hasDelete || isCrit) {
		reason := critReason
		if reason == "" {
			reason = "file deletion"
		}
		return writeJSON(stdout, map[string]any{
			"decision": "force_ask",
			"reason":   fmt.Sprintf("SSDS §21 WF_CRITICAL brake (%s): explicit user confirmation required before editing %q even under --express.", reason, rel),
		})
	}
	if hasDelete {
		return writeJSON(stdout, map[string]any{
			"decision": "force_ask",
			"reason":   fmt.Sprintf("Destructive edit brake: task %q involves file deletion; confirm editing %q.", openTask.ID, rel),
		})
	}
	if isHardSecretOrRawFile(rel) {
		secReason := critReason
		if secReason == "" {
			secReason = "secret/key/certificate file"
		}
		return writeJSON(stdout, map[string]any{
			"decision": "force_ask",
			"reason":   fmt.Sprintf("Secret/raw-media brake (%s): confirm editing %q.", secReason, rel),
		})
	}

	// Bước 2: Chế độ cá nhân WF_FAST hoặc --express: cho qua mọi tệp thường và cấu hình/manifest phát triển thường nhật (package.json, go.mod, vite.config.*, tsconfig.json...), chỉ hỏi 1 lần cho mỗi tệp trọng yếu thật sự (auth, payment, schema, CI...) cho đến khi tệp thực sự đã thay đổi sau lần duyệt đầu.
	if expressMode || strings.EqualFold(workflowTier, "WF_FAST") {
		if isCrit && !isRoutineDevManifestOrConfig(rel) && !hasFileModifiedSinceTaskSnapshot(st, root, openTask.ID, rel) {
			return writeJSON(stdout, map[string]any{
				"decision": "force_ask",
				"reason":   fmt.Sprintf("Critical file brake (%s): confirm editing %q (once per task).", critReason, rel),
			})
		}
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}

	// Bước 3: Quy trình đầy đủ/legacy không bật --express: cho qua tệp test đã mở khóa, và chỉ miễn hỏi lại sau khi tệp trọng yếu hoặc task LARGE thực sự có thay đổi đã duyệt trên đĩa.
	if workspace.TaskAllowsEditTests(root, openTask.ID) && workspace.IsTestFile(rel) && !isCrit {
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if isCrit {
		if !hasFileModifiedSinceTaskSnapshot(st, root, openTask.ID, rel) {
			return writeJSON(stdout, map[string]any{
				"decision": "force_ask",
				"reason":   fmt.Sprintf("File %q is classified as LARGE risk (%s); confirm once for task %q.", rel, critReason, openTask.ID),
			})
		}
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	if strings.EqualFold(openTask.RiskAuto, "LARGE") || strings.EqualFold(openTask.RiskAuto, "HIGH") {
		if !hasAnyTaskFileModifiedSinceSnapshot(st, root, openTask) {
			return writeJSON(stdout, map[string]any{
				"decision": "force_ask",
				"reason":   fmt.Sprintf("Active Sen task %q has risk=%s; confirm editing %q (once per task).", openTask.ID, openTask.RiskAuto, rel),
			})
		}
		return writeJSON(stdout, map[string]any{"decision": "allow"})
	}
	return writeJSON(stdout, map[string]any{"decision": "allow"})
}

// routineDevManifestNames liệt kê các tệp manifest/lock/cấu hình công cụ phát triển thường nhật không cần hỏi lại trên mỗi task ở WF_FAST/express.
var routineDevManifestNames = map[string]bool{
	"package.json": true, "package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true,
	"bun.lock": true, "bun.lockb": true, "go.mod": true, "go.sum": true,
	"pyproject.toml": true, "requirements.txt": true, "cargo.toml": true, "cargo.lock": true,
	"pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"composer.json": true, "gemfile": true, "pubspec.yaml": true,
	"tsconfig.json": true, "jsconfig.json": true,
	"wrangler.toml": true, "wrangler.json": true, "wrangler.jsonc": true,
}

// routineDevConfigPrefixes liệt kê tiền tố tệp cấu hình bundler/linter/test/framework thường xuyên chỉnh sửa khi cập nhật dự án.
var routineDevConfigPrefixes = []string{
	"tsconfig.", "vite.config.", "next.config.", "nuxt.config.", "svelte.config.",
	"astro.config.", "tailwind.config.", "postcss.config.", "eslint.config.",
	"prettier.config.", "jest.config.", "vitest.config.", "webpack.config.",
	"babel.config.", "playwright.config.", "rollup.config.", "drizzle.config.",
}

// isRoutineDevManifestOrConfig trả về true nếu tệp là manifest phụ thuộc hoặc cấu hình build/linter/test thường nhật (không phải bí mật, xác thực, thanh toán hay schema DB).
func isRoutineDevManifestOrConfig(rel string) bool {
	if isHardSecretOrRawFile(rel) {
		return false
	}
	base := strings.ToLower(filepath.Base(filepath.FromSlash(rel)))
	if routineDevManifestNames[base] {
		return true
	}
	for _, pref := range routineDevConfigPrefixes {
		if strings.HasPrefix(base, pref) {
			return true
		}
	}
	return false
}

// isHardSecretOrRawFile nhận diện tệp chứa bí mật (.env thật, khóa riêng, chứng chỉ, token trình quản lý gói, credentials — miễn tệp mẫu .env.example) hoặc tư liệu gốc bất biến luôn bắt buộc hỏi xác nhận.
func isHardSecretOrRawFile(rel string) bool {
	if workspace.IsLockedRawMedia(rel) {
		return true
	}
	return autonomy.ClassifyPath(rel, false) == autonomy.CatSecret
}

// hasFileModifiedSinceTaskSnapshot đối chiếu SHA-256 thực tế trên đĩa với snapshot lúc sen begin để xác minh tệp đã thực sự được người dùng duyệt và chỉnh sửa (chống tự lách sau khi bấm Deny).
func hasFileModifiedSinceTaskSnapshot(st *storage.Store, root, taskID, rel string) bool {
	if st == nil || strings.TrimSpace(root) == "" || strings.TrimSpace(taskID) == "" {
		return false
	}
	snaps, err := st.GetSnapshots(taskID)
	if err != nil {
		return false
	}
	targetKey := workspace.PathKey(rel)
	// Đối chiếu đúng bản ghi snapshot của tệp mục tiêu với nội dung hiện tại trên đĩa.
	for _, sn := range snaps {
		if workspace.PathKey(sn.RelPath) != targetKey {
			continue
		}
		fullPath := filepath.Join(root, filepath.FromSlash(rel))
		raw, rErr := os.ReadFile(fullPath)
		if !sn.ExistedBefore {
			return rErr == nil
		}
		if rErr != nil {
			return false
		}
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:]) != strings.TrimSpace(sn.OrigSHA256)
	}
	return false
}

// hasAnyTaskFileModifiedSinceSnapshot kiểm tra có ít nhất một tệp trong phạm vi task đã thay đổi so với snapshot lúc sen begin hay chưa.
func hasAnyTaskFileModifiedSinceSnapshot(st *storage.Store, root string, openTask *storage.Task) bool {
	if st == nil || openTask == nil {
		return false
	}
	for _, f := range openTask.ScopeFiles {
		if hasFileModifiedSinceTaskSnapshot(st, root, openTask.ID, f) {
			return true
		}
	}
	return false
}

// checkLockedAssetReason trả về thông báo chặn nếu tệp là bài kiểm thử hoặc tư liệu gốc đã khóa (trừ tệp test đã được người dùng mở bằng --allow-edit-tests).
func checkLockedAssetReason(st *storage.Store, root, rel string, openTask *storage.Task) string {
	if !workspace.IsLockedAsset(rel) {
		return ""
	}
	if !workspace.IsLockedRawMedia(rel) && openTask != nil &&
		workspace.TaskAllowsEditTests(root, openTask.ID) && isFileInTaskScope(root, rel, openTask.ScopeFiles) {
		return ""
	}
	targetKey := workspace.PathKey(rel)
	locked := false
	snaps, _ := st.GetSnapshots(workspace.BaselineTaskID)
	for _, s := range snaps {
		if s.IsLockedTest && s.ExistedBefore && workspace.PathKey(s.RelPath) == targetKey {
			locked = true
			break
		}
	}
	if !locked {
		if open := findOpenTask(st); open != nil {
			tsnaps, _ := st.GetSnapshots(open.ID)
			for _, s := range tsnaps {
				if s.IsLockedTest && s.ExistedBefore && workspace.PathKey(s.RelPath) == targetKey {
					locked = true
					break
				}
			}
		}
	}
	if !locked {
		return ""
	}
	if workspace.IsLockedRawMedia(rel) {
		return fmt.Sprintf("Pre-existing raw/master media file %q is locked (immutable) by Sen.", rel)
	}
	return fmt.Sprintf("Pre-existing test file %q is locked by Sen; add a new test file via `sen begin --files`.", rel)
}

// isFileInTaskScope đối chiếu đường dẫn đã chuẩn hóa với danh sách scope_files của task đang mở.
func isFileInTaskScope(root, rel string, scopeFiles []string) bool {
	target := workspace.PathKey(rel)
	for _, sf := range scopeFiles {
		if nsf, err := workspace.NormalizeRelPath(root, sf); err == nil && workspace.PathKey(nsf) == target {
			return true
		}
	}
	return false
}

// commandMutatesRawMedia phát hiện lệnh ffmpeg/magick/convert/sox hoặc lệnh xóa/di chuyển/ghi đè tư liệu gốc raw/master/footage/originals.
func commandMutatesRawMedia(cmdLine string) string {
	for _, seg := range splitShellCommandSegments(cmdLine) {
		tokens := tokenizeShellSegment(seg)
		for idx := 0; idx < len(tokens); idx++ {
			base := strings.ToLower(filepath.Base(strings.ReplaceAll(tokens[idx], "\\", "/")))
			base = strings.TrimSuffix(base, ".exe")
			switch base {
			case "ffmpeg":
				if reason := inspectFFmpegSegment(tokens[idx+1:]); reason != "" {
					return reason
				}
			case "magick", "convert", "mogrify":
				if reason := inspectMagickSegment(tokens[idx+1:]); reason != "" {
					return reason
				}
			case "rm", "del", "erase", "remove-item", "ri", "mv", "move", "move-item", "mi", "cp", "copy", "copy-item", "sox":
				if reason := inspectDestructiveRawMediaSegment(base, tokens[idx+1:]); reason != "" {
					return reason
				}
			}
		}
	}
	return ""
}

// inspectDestructiveRawMediaSegment chặn lệnh hệ thống xóa, di chuyển hoặc ghi đè tệp trong thư mục tư liệu gốc bất biến.
func inspectDestructiveRawMediaSegment(cmdName string, args []string) string {
	var pos []string
	for _, tok := range args {
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}
	for i, p := range pos {
		clean := filepath.ToSlash(strings.ReplaceAll(p, "\\", "/"))
		if !workspace.IsLockedRawMedia(clean) {
			continue
		}
		// Với cp/copy: chỉ chặn nếu đích cuối cùng nằm trong raw/master (cho phép đọc từ raw/ sang output/).
		if (cmdName == "cp" || cmdName == "copy" || cmdName == "copy-item") && i < len(pos)-1 {
			continue
		}
		return fmt.Sprintf("Blocked by Sen: command %q cannot mutate or delete immutable raw/master media (%s).", cmdName, p)
	}
	return ""
}

// inspectFFmpegSegment phân tích các cờ -i và đối số đầu ra của ffmpeg để chặn ghi đè tại chỗ hoặc ghi vào raw/master.
func inspectFFmpegSegment(args []string) string {
	inputs := make(map[string]bool)
	var outputs []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == ";" || tok == "&&" || tok == "||" || tok == "|" {
			break
		}
		if tok == "-i" && i+1 < len(args) {
			i++
			inClean := filepath.ToSlash(strings.ReplaceAll(args[i], "\\", "/"))
			inputs[workspace.PathKey(inClean)] = true
			continue
		}
		if ffmpegValueFlags[strings.ToLower(tok)] && i+1 < len(args) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		outputs = append(outputs, tok)
	}
	for _, outTok := range outputs {
		cleanOut := filepath.ToSlash(strings.ReplaceAll(outTok, "\\", "/"))
		if workspace.IsLockedRawMedia(cleanOut) {
			return fmt.Sprintf("Blocked by Sen: ffmpeg cannot write output into immutable raw/master media folder (%s).", outTok)
		}
		if inputs[workspace.PathKey(cleanOut)] {
			return fmt.Sprintf("Blocked by Sen: ffmpeg cannot overwrite input media file in-place (%s); write to a separate output file.", outTok)
		}
	}
	return ""
}

// inspectMagickSegment chặn lệnh ImageMagick mogrify trên tư liệu gốc hoặc xuất tệp đầu ra đè vào thư mục raw/master.
func inspectMagickSegment(args []string) string {
	var pos []string
	isMogrify := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == ";" || tok == "&&" || tok == "||" || tok == "|" {
			break
		}
		if strings.EqualFold(tok, "mogrify") {
			isMogrify = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}
	if isMogrify {
		for _, p := range pos {
			if workspace.IsLockedRawMedia(p) {
				return fmt.Sprintf("Blocked by Sen: magick mogrify cannot mutate immutable raw/master media (%s).", p)
			}
		}
	}
	if len(pos) >= 1 {
		outTok := pos[len(pos)-1]
		cleanOut := filepath.ToSlash(strings.ReplaceAll(outTok, "\\", "/"))
		if workspace.IsLockedRawMedia(cleanOut) {
			return fmt.Sprintf("Blocked by Sen: magick cannot write output into immutable raw/master media folder (%s).", outTok)
		}
		if len(pos) >= 2 && workspace.PathKey(filepath.ToSlash(strings.ReplaceAll(pos[0], "\\", "/"))) == workspace.PathKey(cleanOut) {
			return fmt.Sprintf("Blocked by Sen: magick cannot overwrite source media file in-place (%s).", outTok)
		}
	}
	return ""
}
