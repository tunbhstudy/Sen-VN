// Tệp hookpin.go lưu đường dẫn sen ghi vào hook trong trạng thái dự án có chữ ký HMAC ("ghim"). Chỉ người dùng chạy
// `sen init` ở terminal thật mới đổi được ghim; bộ kiểm tra hook chỉ tin đường dẫn tuyệt đối khớp đúng ghim.
package bridge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// hookPin là nội dung ghim: lệnh gọi sen đúng như đã ghi vào hook (`sen` trần hoặc đường dẫn tuyệt đối dạng /).
type hookPin struct {
	Bin string `json:"bin"`
}

// hookPinHuman báo lần chạy hiện tại là người dùng ở terminal thật (ngoài mission), được phép đổi ghim. Mặc định false.
var hookPinHuman bool

// AllowHookPinChange để `sen init` báo người dùng đang chạy trực tiếp ở terminal; agent hay mission thì không được đổi ghim.
func AllowHookPinChange(human bool) {
	hookPinHuman = human
}

// Nguồn khóa HMAC (biến gói để kiểm thử thay thế): ghi thì tạo khóa nếu chưa có, đọc thì chỉ dùng khóa đã có.
var (
	ensureHookPinKey = workspace.EnsureProjectHMACKey
	readHookPinKey   = workspace.ReadProjectHMACKey
)

// hookPinPaths trả về tệp ghim và tệp chữ ký trong thư mục trạng thái của dự án.
func hookPinPaths(root string) (string, string) {
	dir := filepath.Join(root, ".sen")
	return filepath.Join(dir, "hook_bin.json"), filepath.Join(dir, "hook_bin.hmac")
}

// saveHookPin ghi ghim kèm chữ ký HMAC; bỏ qua nếu dự án chưa có thư mục trạng thái.
func saveHookPin(root, bin string) error {
	if fi, err := os.Stat(filepath.Join(root, ".sen")); err != nil || !fi.IsDir() {
		return nil
	}
	data, err := json.Marshal(hookPin{Bin: bin})
	if err != nil {
		return err
	}
	key, err := ensureHookPinKey(root)
	if err != nil {
		return err
	}
	pinPath, macPath := hookPinPaths(root)
	if err := os.WriteFile(pinPath, data, 0o600); err != nil {
		return err
	}
	return os.WriteFile(macPath, []byte(workspace.ComputeHMAC(data, key)+"\n"), 0o600)
}

// loadHookPin đọc ghim và chỉ trả về khi chữ ký HMAC khớp (thiếu tệp, thiếu khóa hay bị sửa đều coi như không có ghim).
func loadHookPin(root string) (string, bool) {
	pinPath, macPath := hookPinPaths(root)
	data, err := os.ReadFile(pinPath)
	if err != nil {
		return "", false
	}
	sig, err := os.ReadFile(macPath)
	if err != nil {
		return "", false
	}
	key, err := readHookPinKey(root)
	if err != nil || !workspace.VerifyHMAC(data, key, strings.TrimSpace(string(sig))) {
		return "", false
	}
	var pin hookPin
	if json.Unmarshal(data, &pin) != nil || strings.TrimSpace(pin.Bin) == "" {
		return "", false
	}
	return pin.Bin, true
}

// pinnedAbsolutePath trả về đường dẫn tuyệt đối đã ghim (dạng Clean của hệ điều hành) nếu ghim hợp lệ và không phải `sen` trần.
func pinnedAbsolutePath(root string) (string, bool) {
	bin, ok := loadHookPin(root)
	if !ok || !strings.ContainsAny(bin, `/\`) {
		return "", false
	}
	p := filepath.Clean(filepath.FromSlash(bin))
	if !filepath.IsAbs(p) {
		return "", false
	}
	return p, true
}
