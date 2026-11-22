// Tệp lock.go cung cấp cơ chế khóa liên tiến trình nhẹ (.sen/sen.lock) chống race condition giữa nhiều tiến trình Sen đồng thời.
package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const staleLockAge = 30 * time.Second

// AcquireWorkspaceLock chiếm khóa độc quyền .sen/sen.lock với thời gian chờ tối đa timeout và tự thu hồi khóa treo > 30s.
func AcquireWorkspaceLock(root string, timeout time.Duration) (func(), error) {
	if root == "" {
		return func() {}, nil
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	lockPath := filepath.Join(root, ".sen", "sen.lock")
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d ts=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > staleLockAge {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timeout acquiring workspace lock %s after %s", lockPath, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
