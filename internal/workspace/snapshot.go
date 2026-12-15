// Tệp snapshot.go xử lý quét cây thư mục độc lập với Git, chặn symlink/junction, khóa tư liệu gốc và sao lưu <=10MB.
package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

const (
	// BaselineTaskID định danh mốc trạng thái nền chuẩn của toàn bộ workspace trong bảng snapshots.
	BaselineTaskID = "__BASELINE__"
	// MaxSnapshotBytes giới hạn ngưỡng 10MB để tránh sao chép tệp đa phương tiện dung lượng lớn.
	MaxSnapshotBytes     = 10 * 1024 * 1024
	allowDeleteMarker    = ".allow_delete"
	allowEditTestsMarker = ".allow_edit_tests"
)

// ignoredDirs liệt kê tập thống nhất các thư mục hệ thống/build/cache được bỏ qua trên mọi công cụ quét của Sen.
var ignoredDirs = map[string]bool{
	".git":          true,
	".sen":          true,
	".agents":       true,
	"node_modules":  true,
	".venv":         true,
	"venv":          true,
	"dist":          true,
	"build":         true,
	"__pycache__":   true,
	"vendor":        true,
	"target":        true,
	"bin":           true,
	"obj":           true,
	".next":         true,
	".nuxt":         true,
	".svelte-kit":   true,
	".cache":        true,
	"coverage":      true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".gradle":       true,
	".terraform":    true,
	"pods":          true,
	"out":           true,
	// Bộ nhớ đệm/cấu hình cục bộ của công cụ triển khai, IDE và AI harness (không phải mã nguồn, tránh báo nhầm out-of-scope).
	".wrangler":     true,
	".turbo":        true,
	".parcel-cache": true,
	".vercel":       true,
	".netlify":      true,
	".serverless":   true,
	".expo":         true,
	".angular":      true,
	".dart_tool":    true,
	".tox":          true,
	".ruff_cache":   true,
	".nyc_output":   true,
	".idea":         true,
	".vscode":       true,
	".claude":       true,
	".codex":        true,
	".cursor":       true,
	".windsurf":     true,
}

// IsScanExcludedPath trả về true nếu đường dẫn tương đối nằm trong thư mục bị loại trừ, khớp .senignore hoặc là sản phẩm biên dịch (bộ quét không bao giờ thấy các tệp này).
func IsScanExcludedPath(root, rel string) bool {
	slash := filepath.ToSlash(rel)
	parts := strings.Split(slash, "/")
	for _, dir := range parts[:len(parts)-1] {
		if IsIgnoredDir(dir) {
			return true
		}
	}
	if IsIgnoredArtifactFile(slash) {
		return true
	}
	return matchesSenIgnore(slash, loadSenIgnorePatterns(root))
}

// IsBuiltinExcludedPath giống IsScanExcludedPath nhưng chỉ xét danh sách thư mục/tệp biên dịch cố định của Sen, bỏ qua .senignore (tệp mà agent có thể tự sửa để che thay đổi ngoài phạm vi).
func IsBuiltinExcludedPath(rel string) bool {
	slash := filepath.ToSlash(rel)
	parts := strings.Split(slash, "/")
	for _, dir := range parts[:len(parts)-1] {
		if IsIgnoredDir(dir) {
			return true
		}
	}
	return IsIgnoredArtifactFile(slash)
}

// IsIgnoredDir trả về true nếu tên thư mục nằm trong danh sách thư mục hệ thống/build/cache chuẩn của Sen.
func IsIgnoredDir(name string) bool {
	return ignoredDirs[strings.ToLower(strings.TrimSpace(name))]
}

// ignoredArtifactExts liệt kê phần mở rộng tệp nhị phân/tệp biên dịch tạm cần loại trừ khỏi __BASELINE__ để tránh lỗi giả khi build lại.
var ignoredArtifactExts = map[string]bool{
	".exe":   true,
	".dll":   true,
	".so":    true,
	".dylib": true,
	".pdb":   true,
	".pyc":   true,
	".pyo":   true,
	".class": true,
	".o":     true,
	".obj":   true,
	".a":     true,
	".lib":   true,
	".tmp":   true,
	".bak":   true,
}

// IsIgnoredArtifactFile trả về true nếu tệp có phần mở rộng thuộc nhóm sản phẩm biên dịch/bộ nhớ đệm không cần khóa vào __BASELINE__.
func IsIgnoredArtifactFile(rel string) bool {
	return ignoredArtifactExts[strings.ToLower(filepath.Ext(rel))]
}

// loadSenIgnorePatterns đọc danh sách pattern bỏ qua bổ sung từ tệp .senignore (nếu có tại gốc dự án).
func loadSenIgnorePatterns(root string) []string {
	raw, err := os.ReadFile(filepath.Join(root, ".senignore"))
	if err != nil {
		return nil
	}
	var pats []string
	for _, line := range strings.Split(string(raw), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		pats = append(pats, strings.Trim(filepath.ToSlash(p), "/"))
	}
	return pats
}

// matchesSenIgnore kiểm tra đường dẫn tương đối có khớp bất kỳ mẫu nào trong .senignore hay không.
func matchesSenIgnore(rel string, pats []string) bool {
	if len(pats) == 0 {
		return false
	}
	lowerRel := strings.ToLower(rel)
	base := strings.ToLower(filepath.Base(rel))
	for _, p := range pats {
		lp := strings.ToLower(p)
		if lowerRel == lp || strings.HasPrefix(lowerRel, lp+"/") || base == lp {
			return true
		}
		if ok, err := filepath.Match(lp, base); err == nil && ok {
			return true
		}
	}
	return false
}

// ensureNoSymlinkChain kiểm tra từng chặng thư mục cha bằng os.Lstat để chặn symlink và NTFS junction trỏ ra ngoài.
func ensureNoSymlinkChain(root, rel string) error {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := root
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeIrregular != 0 {
			return fmt.Errorf("symlink or reparse point forbidden in workspace: %s", rel)
		}
	}
	return nil
}

// scanWorkspaceFiles duyệt toàn bộ cây dự án, từ chối symlink/reparse point và thu thập siêu dữ liệu từng tệp.
func scanWorkspaceFiles(root string) (map[string]storage.Snapshot, []storage.Snapshot, error) {
	return scanWorkspaceFilesWithCache(root, nil, nil)
}

// scanWorkspaceFilesWithCache tối ưu hiệu năng O(N) bằng stat-cache (size + mtime_ns): chỉ tính lại SHA-256 khi tệp thay đổi hoặc thuộc forceHashKeys.
func scanWorkspaceFilesWithCache(
	root string,
	baseCache map[string]storage.Snapshot,
	forceHashKeys map[string]bool,
) (map[string]storage.Snapshot, []storage.Snapshot, error) {
	// Bước 1: Tải danh sách loại trừ .senignore và duyệt cây tệp bằng filepath.WalkDir (chặn symlink/junction và bỏ qua thư mục/tệp biên dịch tạm).
	byKey := make(map[string]storage.Snapshot)
	var list []storage.Snapshot
	ignorePats := loadSenIgnorePatterns(root)

	err := filepath.WalkDir(root, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == root {
			return nil
		}
		relRaw, err := filepath.Rel(root, fullPath)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relRaw)
		if d.Type()&os.ModeSymlink != 0 || d.Type()&os.ModeIrregular != 0 {
			return fmt.Errorf("symlink or reparse point forbidden in workspace: %s", rel)
		}
		if d.IsDir() {
			if IsIgnoredDir(d.Name()) || matchesSenIgnore(rel, ignorePats) || isIsolatedNestedProjectDir(fullPath) {
				return filepath.SkipDir
			}
			return nil
		}
		if matchesSenIgnore(rel, ignorePats) || IsIgnoredArtifactFile(rel) {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		// Bước 2: Đọc siêu dữ liệu tệp và tận dụng stat-cache (size + mtime_ns) để tránh băm SHA-256 lại các tệp không đổi.
		info, err := d.Info()
		if err != nil {
			return err
		}
		key := PathKey(rel)
		if baseCache != nil && !forceHashKeys[key] && !IsLockedAsset(rel) {
			if cached, ok := baseCache[key]; ok && cached.OrigSHA256 != "" &&
				cached.OrigSize == info.Size() && cached.OrigMtimeNS == info.ModTime().UnixNano() {
				sn := storage.Snapshot{
					RelPath:       rel,
					ExistedBefore: true,
					OrigSHA256:    cached.OrigSHA256,
					OrigSize:      info.Size(),
					OrigMtimeNS:   info.ModTime().UnixNano(),
					IsLockedTest:  false,
				}
				byKey[key] = sn
				list = append(list, sn)
				return nil
			}
		}
		sn, err := buildFileSnapshot(fullPath, rel, info)
		if err != nil {
			return err
		}
		byKey[key] = sn
		list = append(list, sn)
		return nil
	})
	return byKey, list, err
}

// buildFileSnapshot tính SHA-256 đầy đủ cho tệp <=10MB hoặc sampled-SHA256 (đầu+giữa+cuối) cho tệp >10MB.
func buildFileSnapshot(fullPath, rel string, info fs.FileInfo) (storage.Snapshot, error) {
	sn := storage.Snapshot{
		RelPath:       rel,
		ExistedBefore: true,
		OrigSize:      info.Size(),
		OrigMtimeNS:   info.ModTime().UnixNano(),
		IsLockedTest:  IsLockedAsset(rel),
	}
	if info.Size() > MaxSnapshotBytes {
		sum, err := hashFileSampledSHA256(fullPath, info.Size())
		if err != nil {
			return sn, err
		}
		sn.OrigSHA256 = sum
		return sn, nil
	}
	sum, err := hashFileSHA256(fullPath)
	if err != nil {
		return sn, err
	}
	sn.OrigSHA256 = sum
	return sn, nil
}

// hashFileSampledSHA256 băm kích thước + 64KB đầu + 64KB giữa + 64KB cuối để bảo vệ tệp >10MB trong <1ms.
func hashFileSampledSHA256(fullPath string, size int64) (string, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	const chunk = 64 * 1024
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "sampled:%d:", size)
	buf := make([]byte, chunk)
	offsets := []int64{0, size / 2, size - chunk}
	for _, off := range offsets {
		if off < 0 {
			off = 0
		}
		n, rErr := f.ReadAt(buf, off)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if rErr != nil && rErr != io.EOF {
			return "", rErr
		}
	}
	return "sampled:" + hex.EncodeToString(h.Sum(nil)), nil
}

// hashFileSHA256 đọc luồng dữ liệu tệp và trả về mã băm SHA-256 thập lục phân.
func hashFileSHA256(fullPath string) (string, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyFileBytes sao chép nguyên vẹn từng byte từ tệp nguồn sang tệp sao lưu đích.
func copyFileBytes(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// CaptureBaseline chụp lại trạng thái nền chuẩn của toàn bộ dự án vào khóa __BASELINE__ mà không phụ thuộc Git.
func CaptureBaseline(st *storage.Store, root string) error {
	_, list, err := scanWorkspaceFiles(root)
	if err != nil {
		return fmt.Errorf("scan baseline: %w", err)
	}
	for i := range list {
		list[i].TaskID = BaselineTaskID
	}
	return st.ReplaceSnapshots(BaselineTaskID, list)
}

// BeginTaskSnapshot khóa toàn bộ tệp kiểm thử và tư liệu gốc có sẵn, đồng thời sao lưu các tệp thuộc phạm vi khai báo.
func BeginTaskSnapshot(st *storage.Store, root, taskID string, scopeFiles []string) error {
	return BeginTaskSnapshotWithOpts(st, root, taskID, scopeFiles, false)
}

// BeginTaskSnapshotWithOpts giữ chữ ký tương thích ngược và ủy quyền cho BeginTaskSnapshotWithFlags (mặc định khóa test cũ).
func BeginTaskSnapshotWithOpts(st *storage.Store, root, taskID string, scopeFiles []string, allowDelete bool) error {
	return BeginTaskSnapshotWithFlags(st, root, taskID, scopeFiles, allowDelete, false)
}

// BeginTaskSnapshotWithFlags thiết lập ảnh chụp trước khi sửa mã, luôn khóa raw media và chỉ cho phép sửa test cũ khi người dùng duyệt --allow-edit-tests.
func BeginTaskSnapshotWithFlags(st *storage.Store, root, taskID string, scopeFiles []string, allowDelete, allowEditTests bool) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	normScope, err := normalizeAndValidateScope(root, scopeFiles)
	if err != nil {
		return err
	}
	currentByKey, currentList, err := scanWorkspaceFiles(root)
	if err != nil {
		return err
	}
	for _, rel := range normScope {
		if existing, ok := currentByKey[PathKey(rel)]; ok && existing.IsLockedTest {
			if IsLockedRawMedia(rel) {
				return fmt.Errorf("pre-existing raw/master media file %q is locked (immutable) and cannot be modified", rel)
			}
			if !allowEditTests {
				return fmt.Errorf("pre-existing test file %q is locked and cannot be listed in --files (pass --allow-edit-tests with human confirmation)", rel)
			}
		}
	}
	if baseSnaps, bErr := st.GetSnapshots(BaselineTaskID); bErr == nil && len(baseSnaps) > 0 {
		// Giữ bảo đảm undo từng byte: mọi chỉnh sửa trước sen begin đều bị chặn; thông báo chỉ rõ cách khắc phục hợp lệ (không cần --sync-baseline).
		if err := CheckIntegrity(st, root, "", nil); err != nil {
			return fmt.Errorf("pre-begin workspace integrity violation (unauthorized edit before sen begin): %w — fix: save your change aside, restore the file (e.g. `git checkout -- <file>` or `git stash`), run `sen begin` with the file in --files, then re-apply the change inside the task", err)
		}
	}

	snapBaseDir := filepath.Join(root, ".sen", "snapshots", taskID)
	if err := os.MkdirAll(snapBaseDir, 0o755); err != nil {
		return err
	}
	if allowDelete {
		if err := os.WriteFile(filepath.Join(snapBaseDir, allowDeleteMarker), []byte("1\n"), 0o644); err != nil {
			return err
		}
	}
	if allowEditTests {
		if err := os.WriteFile(filepath.Join(snapBaseDir, allowEditTestsMarker), []byte("1\n"), 0o644); err != nil {
			return err
		}
	}

	snaps, err := collectTaskSnapshots(root, taskID, snapBaseDir, normScope, currentByKey, currentList)
	if err != nil {
		return err
	}
	return st.ReplaceSnapshots(taskID, snaps)
}

// normalizeAndValidateScope chuẩn hóa danh sách tệp phạm vi, loại trùng lặp và cấm chạm vào thư mục bảo vệ .sen/.
func normalizeAndValidateScope(root string, scopeFiles []string) ([]string, error) {
	normScope := make([]string, 0, len(scopeFiles))
	seen := make(map[string]bool)
	for _, raw := range scopeFiles {
		rel, err := NormalizeRelPath(root, raw)
		if err != nil {
			return nil, err
		}
		lower := strings.ToLower(rel)
		if lower == ".sen" || strings.HasPrefix(lower, ".sen/") {
			return nil, fmt.Errorf("cannot include protected .sen path %q in scope", rel)
		}
		if err := CheckNoSubprojectCrossing(root, rel); err != nil {
			return nil, err
		}
		if err := ensureNoSymlinkChain(root, rel); err != nil {
			return nil, err
		}
		key := PathKey(rel)
		if !seen[key] {
			seen[key] = true
			normScope = append(normScope, rel)
		}
	}
	return normScope, nil
}

// storeObjectBackup lưu bản sao chống trùng lặp theo mã băm SHA-256 tại .sen/objects/<h[:2]>/<h>.
func storeObjectBackup(root, srcPath, sha256Hex string) (string, error) {
	if len(sha256Hex) < 4 || strings.HasPrefix(sha256Hex, "sampled:") {
		return "", nil
	}
	objPath := filepath.Join(root, ".sen", "objects", sha256Hex[:2], sha256Hex)
	if info, err := os.Stat(objPath); err == nil && info.Mode().IsRegular() {
		return objPath, nil
	}
	if err := copyFileBytes(srcPath, objPath); err != nil {
		return "", err
	}
	return objPath, nil
}

// collectTaskSnapshots sao lưu các tài sản bị khóa và tệp phạm vi <=10MB vào kho đối tượng chống trùng lặp .sen/objects/.
func collectTaskSnapshots(
	root, taskID, snapBaseDir string,
	normScope []string,
	currentByKey map[string]storage.Snapshot,
	currentList []storage.Snapshot,
) ([]storage.Snapshot, error) {
	_ = snapBaseDir
	scopeKeys := make(map[string]bool, len(normScope))
	for _, rel := range normScope {
		scopeKeys[PathKey(rel)] = true
	}
	var snaps []storage.Snapshot
	for _, item := range currentList {
		if !item.IsLockedTest || scopeKeys[PathKey(item.RelPath)] {
			continue
		}
		item.TaskID = taskID
		if item.OrigSize <= MaxSnapshotBytes && item.OrigSHA256 != "" {
			bkp, err := storeObjectBackup(root, filepath.Join(root, filepath.FromSlash(item.RelPath)), item.OrigSHA256)
			if err != nil {
				return nil, fmt.Errorf("backup locked asset %s: %w", item.RelPath, err)
			}
			item.BackupPath = bkp
		}
		snaps = append(snaps, item)
	}
	for _, rel := range normScope {
		if existing, ok := currentByKey[PathKey(rel)]; ok {
			existing.TaskID = taskID
			existing.IsLockedTest = false
			if existing.OrigSize <= MaxSnapshotBytes && existing.OrigSHA256 != "" {
				bkp, err := storeObjectBackup(root, filepath.Join(root, filepath.FromSlash(existing.RelPath)), existing.OrigSHA256)
				if err != nil {
					return nil, fmt.Errorf("backup scope file %s: %w", existing.RelPath, err)
				}
				existing.BackupPath = bkp
			}
			snaps = append(snaps, existing)
		} else {
			snaps = append(snaps, storage.Snapshot{
				TaskID: taskID, RelPath: rel, ExistedBefore: false, IsLockedTest: false,
			})
		}
	}
	return snaps, nil
}

// AdvanceBaseline nâng mốc __BASELINE__ chỉ cho đúng các tệp thuộc task vừa VERIFIED và tự khóa tệp test/raw mới phát sinh.
func AdvanceBaseline(st *storage.Store, root string, scopeFiles []string) error {
	for _, raw := range scopeFiles {
		rel, err := NormalizeRelPath(root, raw)
		if err != nil {
			return err
		}
		if err := ensureNoSymlinkChain(root, rel); err != nil {
			return err
		}
		// Không đưa tệp thuộc thư mục bị loại trừ vào mốc nền (bộ quét không thấy chúng nên sẽ báo nhầm "deleted").
		if IsScanExcludedPath(root, rel) {
			_ = st.DeleteSnapshotEntry(BaselineTaskID, rel)
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if os.IsNotExist(err) {
			if err := st.DeleteSnapshotEntry(BaselineTaskID, rel); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular file forbidden in verified scope: %s", rel)
		}
		sn, err := buildFileSnapshot(full, rel, info)
		if err != nil {
			return err
		}
		sn.TaskID = BaselineTaskID
		if err := st.UpsertSnapshotEntry(sn); err != nil {
			return err
		}
	}
	return nil
}
