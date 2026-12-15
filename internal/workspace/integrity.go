// Tệp integrity.go đối chiếu tính toàn vẹn của cây thư mục với __BASELINE__ và thực hiện hoàn tác từng byte (UndoTask).
package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// snapshotDrifted phát hiện sự thay đổi nội dung dựa trên SHA-256 (hoặc sampled-SHA256 + kích thước + mtime_ns với tệp >10MB).
func snapshotDrifted(sn storage.Snapshot, cur storage.Snapshot) bool {
	if sn.OrigSHA256 == "" || cur.OrigSHA256 == "" {
		return sn.OrigSize != cur.OrigSize || sn.OrigMtimeNS != cur.OrigMtimeNS
	}
	if strings.HasPrefix(sn.OrigSHA256, "sampled:") || strings.HasPrefix(cur.OrigSHA256, "sampled:") {
		return sn.OrigSHA256 != cur.OrigSHA256 || sn.OrigSize != cur.OrigSize || sn.OrigMtimeNS != cur.OrigMtimeNS
	}
	return sn.OrigSHA256 != cur.OrigSHA256
}

// eolEquivalent trả về true nếu tệp văn bản hiện tại chỉ khác mốc ở kiểu xuống dòng (git core.autocrlf đổi LF<->CRLF khi checkout) — nội dung thật không đổi nên không coi là sửa trái phép.
func eolEquivalent(root, rel, baseSHA string) bool {
	// Bước 1: Chỉ áp dụng cho tệp văn bản <=10MB có mã băm đầy đủ (không phải sampled) và không chứa byte NUL.
	baseSHA = strings.TrimSpace(baseSHA)
	if baseSHA == "" || strings.HasPrefix(baseSHA, "sampled:") {
		return false
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Stat(full)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxSnapshotBytes {
		return false
	}
	raw, err := os.ReadFile(full)
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return false
	}
	// Bước 2: So mã băm của cả hai biến thể LF và CRLF với mốc nền.
	lf := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	crlf := bytes.ReplaceAll(lf, []byte("\n"), []byte("\r\n"))
	for _, variant := range [][]byte{lf, crlf} {
		sum := sha256.Sum256(variant)
		if hex.EncodeToString(sum[:]) == baseSHA {
			return true
		}
	}
	return false
}

// TaskAllowsDelete kiểm tra xem task hiện tại có được mở kèm cờ cho phép xóa tệp (--allow-delete) hay không.
func TaskAllowsDelete(root, taskID string) bool {
	if taskID == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(root, ".sen", "snapshots", taskID, allowDeleteMarker))
	return err == nil
}

// TaskAllowsEditTests kiểm tra xem task hiện tại có được người dùng phê duyệt mở khóa sửa tệp test cũ (--allow-edit-tests) hay không.
func TaskAllowsEditTests(root, taskID string) bool {
	if taskID == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(root, ".sen", "snapshots", taskID, allowEditTestsMarker))
	return err == nil
}

// CheckIntegrity đảm bảo không có tệp test/raw bị khóa nào bị sửa đổi và không có tệp ngoài phạm vi bị thêm/sửa/xóa lén.
func CheckIntegrity(st *storage.Store, root, taskID string, scopeFiles []string) error {
	if taskID != "" {
		if err := ValidateTaskID(taskID); err != nil {
			return err
		}
	}
	baseSnaps, err := st.GetSnapshots(BaselineTaskID)
	if err != nil {
		return err
	}
	baseByKey := make(map[string]storage.Snapshot, len(baseSnaps))
	for _, b := range baseSnaps {
		baseByKey[PathKey(b.RelPath)] = b
	}

	allowedKeys := make(map[string]bool)
	for _, raw := range scopeFiles {
		rel, err := NormalizeRelPath(root, raw)
		if err != nil {
			return err
		}
		if err := ensureNoSymlinkChain(root, rel); err != nil {
			return err
		}
		allowedKeys[PathKey(rel)] = true
	}

	currentByKey, _, err := scanWorkspaceFilesWithCache(root, baseByKey, allowedKeys)
	if err != nil {
		return err
	}

	if err := verifyLockedTestsUntouched(st, root, taskID, allowedKeys, currentByKey); err != nil {
		return err
	}

	// Phát hiện tệp bị chỉnh sửa ngoài phạm vi hoặc tệp lạ mới phát sinh không nằm trong scope_files.
	for key, cur := range currentByKey {
		if base, existed := baseByKey[key]; existed {
			if snapshotDrifted(base, cur) && !allowedKeys[key] && !eolEquivalent(root, cur.RelPath, base.OrigSHA256) {
				return fmt.Errorf("out-of-scope file modified: %s", cur.RelPath)
			}
		} else if !allowedKeys[key] {
			return fmt.Errorf("out-of-scope untracked file created: %s", cur.RelPath)
		}
	}

	// Phát hiện hành vi xóa tệp ngoài phạm vi hoặc xóa tệp trong phạm vi khi chưa khai báo --allow-delete.
	// Chỉ miễn thư mục/tệp biên dịch cố định của Sen: mẫu .senignore thêm sau mốc nền không được che tệp đã có trong baseline.
	allowDel := TaskAllowsDelete(root, taskID)
	for key, base := range baseByKey {
		if IsBuiltinExcludedPath(base.RelPath) {
			continue
		}
		if _, exists := currentByKey[key]; !exists {
			if !allowedKeys[key] {
				return fmt.Errorf("out-of-scope file deleted: %s", base.RelPath)
			}
			if !allowDel {
				return fmt.Errorf("scoped file %q deleted without --allow-delete (LARGE risk)", base.RelPath)
			}
		}
	}
	return nil
}

// verifyLockedTestsUntouched kiểm tra toàn bộ tệp kiểm thử và tư liệu gốc bị khóa (chỉ miễn các tệp test nằm trong phạm vi khi task có --allow-edit-tests).
func verifyLockedTestsUntouched(st *storage.Store, root, taskID string, allowedKeys map[string]bool, currentByKey map[string]storage.Snapshot) error {
	// Bước 1: Gom các bộ snapshot cần đối chiếu (mốc nền + task hiện tại).
	allowEditTests := TaskAllowsEditTests(root, taskID)
	checkIDs := []string{BaselineTaskID}
	if taskID != "" {
		checkIDs = append(checkIDs, taskID)
	}
	for _, tid := range checkIDs {
		snaps, err := st.GetSnapshots(tid)
		if err != nil {
			return err
		}
		// Bước 2: Mỗi tệp test/raw bị khóa phải còn nguyên (chỉ khác kiểu xuống dòng thì vẫn hợp lệ, trừ raw media).
		for _, sn := range snaps {
			if !sn.IsLockedTest || !sn.ExistedBefore {
				continue
			}
			key := PathKey(sn.RelPath)
			if allowEditTests && !IsLockedRawMedia(sn.RelPath) && allowedKeys[key] {
				continue
			}
			cur, exists := currentByKey[key]
			if !exists {
				if IsLockedRawMedia(sn.RelPath) {
					return fmt.Errorf("locked raw/master media file deleted: %s", sn.RelPath)
				}
				return fmt.Errorf("locked test file deleted: %s", sn.RelPath)
			}
			if snapshotDrifted(sn, cur) && (IsLockedRawMedia(sn.RelPath) || !eolEquivalent(root, sn.RelPath, sn.OrigSHA256)) {
				if IsLockedRawMedia(sn.RelPath) {
					return fmt.Errorf("locked raw/master media file modified: %s", sn.RelPath)
				}
				return fmt.Errorf("locked test file modified: %s", sn.RelPath)
			}
		}
	}
	return nil
}

// UndoTask chỉ cho phép hoàn tác task đang OPEN: khôi phục từng byte tệp cũ, xóa tệp mới sinh và đánh dấu UNDONE.
func UndoTask(st *storage.Store, root, taskID string) ([]string, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return nil, err
	}
	task, err := st.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if task.Status != "OPEN" {
		return nil, fmt.Errorf("cannot undo task %q with status %s: only OPEN tasks can be undone", taskID, task.Status)
	}
	snaps, err := st.GetSnapshots(taskID)
	if err != nil {
		return nil, err
	}
	var restored []string
	for _, sn := range snaps {
		changed, err := restoreSingleSnapshot(root, sn)
		if err != nil {
			return restored, err
		}
		if changed {
			restored = append(restored, sn.RelPath)
		}
	}
	if err := st.UpdateTaskStatus(taskID, "UNDONE"); err != nil {
		return restored, err
	}
	ClearQuarantineReset(root, taskID)
	return restored, nil
}

// restoreSingleSnapshot phục hồi an toàn một tệp đơn lẻ sau khi kiểm tra chuỗi thư mục cha không chứa symlink.
func restoreSingleSnapshot(root string, sn storage.Snapshot) (bool, error) {
	parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(sn.RelPath)))
	if parentRel != "." && parentRel != "" {
		if err := ensureNoSymlinkChain(root, parentRel); err != nil {
			return false, err
		}
	}
	dst := filepath.Join(root, filepath.FromSlash(sn.RelPath))
	linfo, lerr := os.Lstat(dst)

	if !sn.ExistedBefore {
		if lerr == nil {
			if err := os.Remove(dst); err != nil {
				return false, fmt.Errorf("remove created file %s: %w", sn.RelPath, err)
			}
			return true, nil
		}
		return false, nil
	}

	needsRestore := false
	if os.IsNotExist(lerr) {
		needsRestore = true
	} else if lerr != nil {
		return false, lerr
	} else if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		if err := os.Remove(dst); err != nil {
			return false, fmt.Errorf("remove irregular/symlink %s: %w", sn.RelPath, err)
		}
		needsRestore = true
	} else {
		cur, err := buildFileSnapshot(dst, sn.RelPath, linfo)
		if err != nil {
			return false, err
		}
		needsRestore = snapshotDrifted(sn, cur)
	}

	if !needsRestore {
		return false, nil
	}
	if sn.BackupPath == "" {
		return false, fmt.Errorf("cannot restore >10MB file %s (not backed up by policy)", sn.RelPath)
	}
	if err := copyFileBytes(sn.BackupPath, dst); err != nil {
		return false, fmt.Errorf("restore %s: %w", sn.RelPath, err)
	}
	return true, nil
}

// GarbageCollectSnapshots dọn dẹp thư mục snapshot của các task đã đóng (VERIFIED/UNDONE) và các đối tượng mồ côi trong .sen/objects/.
func GarbageCollectSnapshots(st *storage.Store, root string) (removedDirs int, removedObjects int, err error) {
	tasks, err := st.ListTasks()
	if err != nil {
		return 0, 0, err
	}
	openTaskIDs := make(map[string]bool)
	referencedObjects := make(map[string]bool)
	for _, t := range tasks {
		if t.Status == "OPEN" {
			openTaskIDs[t.ID] = true
			if snaps, sErr := st.GetSnapshots(t.ID); sErr == nil {
				for _, sn := range snaps {
					if sn.BackupPath != "" {
						referencedObjects[PathKey(filepath.Clean(sn.BackupPath))] = true
					}
				}
			}
		}
	}

	snapRoot := filepath.Join(root, ".sen", "snapshots")
	if entries, rErr := os.ReadDir(snapRoot); rErr == nil {
		for _, e := range entries {
			if e.IsDir() && !openTaskIDs[e.Name()] {
				if os.RemoveAll(filepath.Join(snapRoot, e.Name())) == nil {
					removedDirs++
				}
			}
		}
	}

	objRoot := filepath.Join(root, ".sen", "objects")
	_ = filepath.WalkDir(objRoot, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return nil
		}
		if !referencedObjects[PathKey(filepath.Clean(p))] {
			if os.Remove(p) == nil {
				removedObjects++
			}
		}
		return nil
	})
	return removedDirs, removedObjects, nil
}
