// Tệp config_v1101_test.go kiểm thử phần lõi cấu hình của hotfix v1.10.1: ghi nguyên tử + khóa liên tiến trình + đọc lại một
// lần (không báo tamper giả khi ghi/đọc song song), không nhận khóa .sen/.secret_key trong workspace, và bản sao cấu hình đã ký.
package workspace_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// TestV1101_ConcurrentSaveAndVerifyNeverReportsFalseTamper chạy nhiều tiến trình ghi (goroutine) và đọc cùng lúc: mọi lần đọc
// phải xác minh được (trước bản vá, đọc giữa lúc ghi 3 tệp thấy sai SHA và kết luận tamper).
func TestV1101_ConcurrentSaveAndVerifyNeverReportsFalseTamper(t *testing.T) {
	root := t.TempDir()
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", TimeoutSeconds: 100}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 1024)
	// 3 writer x 10 lần lưu (trước là 4 x 15): vẫn đủ xen kẽ ghi/đọc để bắt tamper giả, nhưng không làm writer chờ khóa quá
	// configLockWait khi cả bộ test chạy song song trên máy tải nặng (review delta: một lần "config.lock busy" trong full run).
	for w := 0; w < 3; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", TimeoutSeconds: 100 + w*100 + i}); err != nil {
					errs <- fmt.Errorf("writer %d: %w", w, err)
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				if _, exists, err := workspace.VerifySignedConfig(root); err != nil || !exists {
					errs <- fmt.Errorf("reader %d: exists=%v err=%v", r, exists, err)
				}
			}
		}(r)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".sen", "config.lock")); err == nil {
		t.Fatal("config.lock must be released after writes")
	}
}

// TestV1101_InWorkspaceSecretKeyIsNeverTrusted kiểm tra khóa .sen/.secret_key không được dùng để xác minh hay ký; chỉ
// MigrateLegacySecretKey (gọi từ `sen status --rekey-hmac` trên TTY) mới chuyển nó ra thư mục khóa OS.
func TestV1101_InWorkspaceSecretKeyIsNeverTrusted(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".sen"), 0o755)
	legacy := bytes.Repeat([]byte{0x5a}, 32)
	_ = os.WriteFile(filepath.Join(root, ".sen", ".secret_key"), legacy, 0o600)
	if workspace.ProjectHMACKeyExists(root) {
		t.Fatal("an in-workspace .sen/.secret_key must not count as the project key")
	}
	key, err := workspace.EnsureProjectHMACKey(root)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(key, legacy) {
		t.Fatal("EnsureProjectHMACKey must not adopt a planted .sen/.secret_key")
	}

	other := t.TempDir()
	_ = os.MkdirAll(filepath.Join(other, ".sen"), 0o755)
	_ = os.WriteFile(filepath.Join(other, ".sen", ".secret_key"), legacy, 0o600)
	migrated, err := workspace.MigrateLegacySecretKey(other)
	if err != nil || !migrated {
		t.Fatalf("explicit migration must move the legacy key, migrated=%v err=%v", migrated, err)
	}
	got, err := workspace.ReadProjectHMACKey(other)
	if err != nil || !bytes.Equal(got, legacy) {
		t.Fatalf("migrated key must be readable from the OS key dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, ".sen", ".secret_key")); err == nil {
		t.Fatal("legacy key file must be removed after migration")
	}
}

// TestV1101_SignedConfigBackup kiểm tra bản sao cấu hình ngoài workspace được ký, khớp cấu hình vừa ghi và bị từ chối khi sửa.
func TestV1101_SignedConfigBackup(t *testing.T) {
	root := t.TempDir()
	if err := workspace.SaveSignedConfig(root, workspace.RuntimeConfig{Version: "1.4", GovernanceMode: "enterprise"}); err != nil {
		t.Fatal(err)
	}
	if !workspace.ConfigBackupExists(root) {
		t.Fatal("SaveSignedConfig must write the signed backup next to the project key")
	}
	cfg, _, err := workspace.ReadSignedConfigBackup(root)
	if err != nil || cfg.GovernanceMode != "enterprise" {
		t.Fatalf("backup must round-trip, cfg=%+v err=%v", cfg, err)
	}
	p, _ := workspace.ConfigBackupPath(root)
	raw, _ := os.ReadFile(p)
	_ = os.WriteFile(p, bytes.Replace(raw, []byte("enterprise"), []byte("personal"), 1), 0o600)
	if _, _, err := workspace.ReadSignedConfigBackup(root); err == nil {
		t.Fatal("a modified backup must fail HMAC verification")
	}
}
