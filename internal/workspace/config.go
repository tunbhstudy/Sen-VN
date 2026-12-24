// Tệp config.go hợp nhất toàn bộ logic đọc, ghi và ký HMAC-SHA256 cho .sen/config.json với khóa bí mật lưu ngoài workspace.
package workspace

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

// RuntimeConfig ánh xạ cấu hình kiểm chứng, phiên bản SSDS, chế độ Dual-Mode, tiêu chuẩn SEO/Comment và quyền Git/CI tại .sen/config.json.
type RuntimeConfig struct {
	Version                  string   `json:"version"`
	SSDSVersion              string   `json:"ssds_version,omitempty"`
	ProjectID                string   `json:"project_id,omitempty"`
	AllowedBinaries          []string `json:"allowed_binaries,omitempty"`
	ProjectVerifyCmd         []string `json:"project_verify_cmd,omitempty"`
	TimeoutSeconds           int      `json:"timeout_seconds,omitempty"`
	ExpressMode              bool     `json:"express_mode"`
	DomainProfile            string   `json:"domain_profile,omitempty"`
	GovernanceMode           string   `json:"governance_mode,omitempty"`
	SEOStandard              string   `json:"seo_standard,omitempty"`
	CommentStandard          string   `json:"comment_standard,omitempty"`
	WebGuardStandard         string   `json:"web_guard_standard,omitempty"`
	GitAutoPush              bool     `json:"git_auto_push,omitempty"`
	GitAutoPushMain          bool     `json:"git_auto_push_main,omitempty"`
	GitMainApprovedRemoteURL string   `json:"git_main_approved_remote_url,omitempty"`
	GitMainApprovedBranch    string   `json:"git_main_approved_branch,omitempty"`
	GitWatchCI               bool     `json:"git_watch_ci,omitempty"`
	MaxCIRepairRounds        int      `json:"max_ci_repair_rounds,omitempty"`
	ResponseLanguage         string   `json:"response_language,omitempty"`
	// Autonomy bật chế độ tự hành không ngắt quãng ("on"): force_ask thường được tự cho phép kèm nhật ký, nhóm quyết định quan trọng bị hoãn vào .sen/decisions.json.
	Autonomy string `json:"autonomy,omitempty"`
	// AutonomyNonce là mã ngẫu nhiên sinh mỗi lần người dùng chạy `sen status --autonomy`; bản sao ngoài workspace phải mang đúng mã này (bản sao cũ của lần bật trước không khớp cấu hình hiện tại).
	AutonomyNonce string `json:"autonomy_nonce,omitempty"`
	// ConfigGeneration là số thế hệ do SaveSignedConfig tự tăng ở mỗi lần lưu (giá trị của bên gọi bị bỏ qua). Nó phân biệt
	// config cũ hơn bị chép lại (thế hệ thấp hơn bản sao đã ký) với config do Sen v1.10.0 ghi (không có trường này).
	ConfigGeneration int64 `json:"config_generation,omitempty"`
}

// NormalizeResponseLanguage chuẩn hóa tùy chọn ngôn ngữ phản hồi (auto|vi|en) dùng cho chỉ thị chống lãng quên tại hook.
func NormalizeResponseLanguage(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" || v == "auto" {
		return "auto", nil
	}
	if v == "vi" || v == "en" {
		return v, nil
	}
	return "", fmt.Errorf("invalid --lang %q: must be auto, vi, or en", raw)
}

// canonicalProjectPath phân giải cả Symlink lẫn NTFS Junction từng chặng (gọt tiền tố \??\ và \\?\) để luôn sinh duy nhất một khóa HMAC.
func canonicalProjectPath(root string) string {
	// Bước 1: Chuẩn hóa đường dẫn tuyệt đối và lặp tối đa 8 vòng phân giải os.Readlink trên từng chặng cho NTFS Junction.
	cur, err := filepath.Abs(root)
	if err != nil {
		cur = filepath.Clean(root)
	}
	for hop := 0; hop < 8; hop++ {
		next, changed := resolveOneReadlinkSegment(cur)
		if !changed {
			break
		}
		cur = next
	}
	// Bước 2: Chạy thêm EvalSymlinks chuẩn và cắt sạch các tiền tố thiết bị Windows (\??\, \\?\) trước khi băm khóa.
	if realRoot, lErr := filepath.EvalSymlinks(cur); lErr == nil && strings.TrimSpace(realRoot) != "" {
		cur = realRoot
	}
	// Bước 3: Hỏi hệ điều hành đường dẫn vật lý cuối cùng (ổ subst/ổ mạng ánh xạ không phải reparse point nên bước 1-2 không phân giải được) để bí danh ổ đĩa không sinh khóa/bản sao trạng thái mới.
	if final, ok := osFinalPath(cur); ok && strings.TrimSpace(final) != "" {
		cur = final
	}
	return stripWindowsDevicePrefix(cur)
}

// resolveOneReadlinkSegment dò từ gốc xuống lá và thay thế chặng đầu tiên trả về đích hợp lệ qua os.Readlink (kể cả mklink /J).
func resolveOneReadlinkSegment(absPath string) (string, bool) {
	cleaned := stripWindowsDevicePrefix(absPath)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned[len(vol):], string(filepath.Separator))
	if rest == "" {
		return cleaned, false
	}
	parts := strings.Split(rest, string(filepath.Separator))
	prefix := vol + string(filepath.Separator)
	// Duyệt từng thành phần thư mục từ cha xuống con để bắt cả Junction nằm ở thư mục trung gian.
	for i, part := range parts {
		candidate := filepath.Join(prefix, part)
		if target, err := os.Readlink(candidate); err == nil && strings.TrimSpace(target) != "" {
			normTarget := stripWindowsDevicePrefix(target)
			if !filepath.IsAbs(normTarget) {
				normTarget = filepath.Join(filepath.Dir(candidate), normTarget)
			}
			if i+1 < len(parts) {
				normTarget = filepath.Join(append([]string{normTarget}, parts[i+1:]...)...)
			}
			return filepath.Clean(normTarget), normTarget != cleaned
		}
		prefix = candidate
	}
	return cleaned, false
}

// stripWindowsDevicePrefix loại bỏ tiền tố đường dẫn thiết bị NT (\??\, \\?\UNC\, \\?\) để đồng nhất chuỗi đường dẫn ổ đĩa.
func stripWindowsDevicePrefix(p string) string {
	s := strings.TrimSpace(p)
	s = strings.TrimPrefix(s, `\??\`)
	if strings.HasPrefix(strings.ToUpper(s), `\\?\UNC\`) {
		s = `\\` + s[8:]
	} else if strings.HasPrefix(s, `\\?\`) {
		s = s[4:]
	}
	return filepath.Clean(s)
}

// ProjectHMACKeyPath trả về đường dẫn khóa bí mật 32-byte (đã chuẩn hóa EvalSymlinks) lưu tại thư mục cấu hình cấp user ngoài workspace.
func ProjectHMACKeyPath(root string) (string, error) {
	canonRoot := canonicalProjectPath(root)
	rootHash := sha256HexBytes([]byte(PathKey(canonRoot)))
	keyName := rootHash[:24] + ".key"

	// Không bao giờ rơi về khóa trong workspace (.sen/.secret_key) khi thiếu thư mục người dùng: agent có thể tự ghi tệp đó (fail-closed).
	cfgDir, err := TrustedUserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, "sen-vn", "keys", keyName), nil
}

// TrustedUserConfigDir trả về thư mục cấu hình người dùng phân giải qua API hồ sơ của hệ điều hành (không đọc APPDATA/XDG_CONFIG_HOME do tiến trình con tự đặt); lỗi nếu không xác định được.
func TrustedUserConfigDir() (string, error) {
	if trustedConfigDirOverride != "" {
		return trustedConfigDirOverride, nil
	}
	dir, err := osTrustedConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("cannot resolve the user config directory from the OS profile (refusing in-workspace key fallback): %v", err)
	}
	return dir, nil
}

// trustedConfigDirOverride chỉ được đặt từ bên trong tiến trình (test qua SetTrustedConfigDirForTesting, hoặc bản build -tags=sentest); bản phát hành không đọc biến môi trường nào để đổi thư mục khóa.
var trustedConfigDirOverride string

// SetTrustedConfigDirForTesting trỏ thư mục khóa/bản sao vào thư mục tạm của bộ test (không ghi rác vào thư mục khóa thật) và trả về hàm khôi phục.
func SetTrustedConfigDirForTesting(dir string) (restore func()) {
	prev := trustedConfigDirOverride
	trustedConfigDirOverride = dir
	return func() { trustedConfigDirOverride = prev }
}

// trustedHomeDirOverride chỉ được đặt từ bên trong tiến trình (test qua SetTrustedHomeDirForTesting, hoặc bản build
// -tags=sentest đọc SEN_TEST_HOME_DIR); bản phát hành không đọc biến môi trường nào để đổi thư mục home.
var trustedHomeDirOverride string

// SetTrustedHomeDirForTesting trỏ thư mục home (nơi Sen kiểm ~/.claude, ~/.codex) vào thư mục tạm của bộ test để cấu hình
// Harness thật của máy (vd. hook Orca trong ~/.claude/settings.json) không làm hỏng kết quả test; trả về hàm khôi phục.
func SetTrustedHomeDirForTesting(dir string) (restore func()) {
	prev := trustedHomeDirOverride
	trustedHomeDirOverride = dir
	return func() { trustedHomeDirOverride = prev }
}

// TrustedUserHomeDir trả về thư mục home phân giải qua API hồ sơ của hệ điều hành (không đọc USERPROFILE/HOME do tiến trình con tự đặt).
func TrustedUserHomeDir() (string, error) {
	if trustedHomeDirOverride != "" {
		return trustedHomeDirOverride, nil
	}
	dir, err := osTrustedHomeDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("cannot resolve the user home directory from the OS profile: %v", err)
	}
	return dir, nil
}

// ProtectedInstallDirs trả về các thư mục cài đặt cần quyền quản trị để ghi (Program Files trên Windows, /usr/bin... trên Unix).
func ProtectedInstallDirs() []string {
	return osProtectedInstallDirs()
}

// rawProjectHMACKeyPath tính đường dẫn khóa theo chuỗi đường dẫn chưa phân giải Junction để tự động di trú khóa cũ không gây đứt gãy.
func rawProjectHMACKeyPath(root string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = filepath.Clean(root)
	}
	cfgDir, err := TrustedUserConfigDir()
	if err != nil {
		return "", err
	}
	rootHash := sha256HexBytes([]byte(PathKey(absRoot)))
	return filepath.Join(cfgDir, "sen-vn", "keys", rootHash[:24]+".key"), nil
}

// EnsureProjectHMACKey đọc hoặc sinh mới khóa bí mật HMAC 32-byte tại thư mục khóa của OS. Không bao giờ nhận khóa
// .sen/.secret_key trong workspace (agent tự ghi được tệp đó); khóa cũ chỉ được di trú qua `sen status --rekey-hmac` trên TTY.
func EnsureProjectHMACKey(root string) ([]byte, error) {
	if key, err := readExistingProjectHMACKey(root); err == nil {
		return key, nil
	}
	osKeyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(osKeyPath, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// MigrateLegacySecretKey chuyển khóa kiểu cũ .sen/.secret_key ra thư mục khóa của OS khi dự án chưa có khóa OS; chỉ gọi từ
// `sen status --rekey-hmac` (lệnh buộc người dùng gõ ở terminal). Trả về true nếu đã di trú.
func MigrateLegacySecretKey(root string) (bool, error) {
	if _, err := readExistingProjectHMACKey(root); err == nil {
		return false, nil
	}
	legacyPath := filepath.Join(root, ".sen", ".secret_key")
	legacyKey, err := os.ReadFile(legacyPath)
	if err != nil || len(legacyKey) < 32 {
		return false, nil
	}
	osKeyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return false, err
	}
	if err := WriteFileAtomic(osKeyPath, legacyKey, 0o600); err != nil {
		return false, err
	}
	_ = os.Remove(legacyPath)
	return true, nil
}

// WriteFileAtomic ghi tệp qua tệp tạm cùng thư mục, fsync rồi đổi tên đè lên đích, để tiến trình đọc song song không bao giờ
// thấy nội dung ghi dở (nguyên nhân báo tamper giả khi hai hook chạy cùng lúc).
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		cleanup()
		return err
	}
	// Windows có thể từ chối đổi tên khi tiến trình khác đang mở tệp đích để đọc: thử lại vài lần trong thời gian ngắn.
	var rErr error
	for attempt := 0; attempt < 20; attempt++ {
		if rErr = os.Rename(tmpName, path); rErr == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	cleanup()
	return rErr
}

// configLockStale là tuổi tối đa của tệp khóa ghi cấu hình; quá hạn nghĩa là tiến trình ghi đã chết giữa chừng.
const configLockStale = 10 * time.Second

// configLockWait là thời gian tối đa chờ lấy khóa (dưới configLockStale): mỗi lần ghi có 4 lần fsync, máy đang tải nặng với
// nhiều hook song song có thể phải xếp hàng vài giây.
const configLockWait = 8 * time.Second

// acquireConfigLock giữ khóa liên tiến trình .sen/config.lock trong lúc ghi bộ 3 tệp cấu hình (hai hook chạy song song
// không được xen kẽ config.json của bên này với config.sha256 của bên kia).
func acquireConfigLock(senDir string) (func(), error) {
	lock := filepath.Join(senDir, "config.lock")
	deadline := time.Now().Add(configLockWait)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = os.Remove(lock) }, nil
		}
		// Chỉ chờ khi khóa đang bị giữ (tồn tại, hoặc Windows báo access denied lúc tệp khóa đang chờ xóa); lỗi khác (thiếu thư mục .sen...) trả về ngay.
		if !os.IsExist(err) && !os.IsPermission(err) {
			return nil, err
		}
		if fi, sErr := os.Stat(lock); sErr == nil && time.Since(fi.ModTime()) > configLockStale {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("another sen process is writing .sen/config.json (config.lock busy)")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// waitConfigLock chờ tối đa d cho tới khi không còn tiến trình nào đang ghi cấu hình (bỏ qua khóa quá hạn).
func waitConfigLock(root string, d time.Duration) {
	lock := filepath.Join(root, ".sen", "config.lock")
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		fi, err := os.Stat(lock)
		if err != nil || time.Since(fi.ModTime()) > configLockStale {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// ComputeHMAC tính mã xác thực HMAC-SHA256 dạng chuỗi thập lục phân viết thường.
func ComputeHMAC(data, key []byte) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyHMAC đối chiếu chữ ký HMAC-SHA256 theo thời gian hằng số để chống tấn công timing.
func VerifyHMAC(data, key []byte, expectedHex string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(expectedHex))
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return hmac.Equal(m.Sum(nil), got)
}

// configVerifyRetryDelay là khoảng chờ trước lần đọc lại duy nhất khi chữ ký không khớp (tránh kết luận tamper giữa lúc tiến trình khác đang ghi).
var configVerifyRetryDelay = 60 * time.Millisecond

// VerifySignedConfig kiểm tra nghiêm ngặt .sen/config.json, .sen/config.sha256 và bắt buộc .sen/config.hmac (chống hạ cấp HMAC).
// Lần đầu không khớp thì chờ một nhịp rồi đọc lại đúng một lần TRONG khóa ghi .sen/config.lock (người ghi giữ cùng khóa,
// nên lần đọc lại luôn thấy bộ 3 tệp nhất quán) trước khi kết luận tamper.
// Trả về exists=false, err=nil khi cả 3 tệp đều vắng: bên gọi muốn ghi cấu hình phải tự kiểm dấu vết dự án cũ (khóa, bản sao)
// trước khi coi đây là dự án mới (xem bridge.ConfigAbsenceTamperReason).
func VerifySignedConfig(root string) (*RuntimeConfig, bool, error) {
	cfg, exists, err := verifySignedConfigOnce(root)
	if err == nil {
		return cfg, exists, nil
	}
	time.Sleep(configVerifyRetryDelay)
	if release, lErr := acquireConfigLock(filepath.Join(root, ".sen")); lErr == nil {
		defer release()
	} else {
		// Không lấy được khóa (thư mục chỉ đọc, khóa bận quá lâu): vẫn chờ người ghi xong rồi đọc lại như cũ.
		waitConfigLock(root, time.Second)
	}
	return verifySignedConfigOnce(root)
}

// verifySignedConfigOnce là một lần đọc và đối chiếu bộ 3 tệp cấu hình đã ký.
func verifySignedConfigOnce(root string) (*RuntimeConfig, bool, error) {
	cfgPath := filepath.Join(root, ".sen", "config.json")
	sumPath := filepath.Join(root, ".sen", "config.sha256")
	hmacPath := filepath.Join(root, ".sen", "config.hmac")

	_, cfgErr := os.Stat(cfgPath)
	_, sumErr := os.Stat(sumPath)
	_, hmacErr := os.Stat(hmacPath)

	hasCfg := cfgErr == nil
	hasSum := sumErr == nil
	hasHmac := hmacErr == nil

	if !hasCfg && !hasSum && !hasHmac {
		return nil, false, nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil || len(raw) == 0 {
		return nil, true, fmt.Errorf(".sen/config.json missing or empty while signature exists (tampering detected)")
	}
	sumBytes, sErr := os.ReadFile(sumPath)
	if sErr != nil {
		return nil, true, fmt.Errorf(".sen/config.sha256 missing (tampering detected)")
	}
	if strings.TrimSpace(string(sumBytes)) != sha256HexBytes(raw) {
		return nil, true, fmt.Errorf(".sen/config.json integrity hash mismatch (tampering detected)")
	}

	// Bắt buộc phải có config.hmac — tuyệt đối không cho phép xóa config.hmac để hạ cấp xuống SHA-256 thuần.
	sigBytes, hErr := os.ReadFile(hmacPath)
	if hErr != nil {
		return nil, true, fmt.Errorf(".sen/config.hmac missing — HMAC downgrade rejected (tampering detected)")
	}
	key, kErr := readExistingProjectHMACKey(root)
	if kErr != nil || !VerifyHMAC(raw, key, string(sigBytes)) {
		return nil, true, fmt.Errorf(".sen/config.json HMAC signature mismatch (tampering detected)")
	}
	// Chống phát lại bộ 3 tệp cũ hợp lệ: bản sao đã ký ngoài workspace luôn được ghi (trong cùng khóa) ngay sau mỗi lần lưu,
	// nên config.json phải trùng nó, trừ khi do Sen cũ hơn ghi (không có số thế hệ) hoặc mang thế hệ mới hơn. Dự án nâng cấp
	// từ v1.10.0 chưa có bản sao thì bỏ qua bước này.
	if err := checkConfigMatchesSignedBackup(root, raw, key); err != nil {
		return nil, true, err
	}

	var cfg RuntimeConfig
	if jErr := json.Unmarshal(raw, &cfg); jErr != nil {
		return nil, true, fmt.Errorf("invalid .sen/config.json: %w", jErr)
	}
	return &cfg, true, nil
}

// SaveSignedConfig ghi .sen/config.json kèm chữ ký .sen/config.sha256 và .sen/config.hmac bằng khóa OS-level: giữ khóa
// liên tiến trình, ghi từng tệp nguyên tử (tệp tạm + fsync + rename) rồi lưu bản sao đã ký ra thư mục khóa ngoài workspace.
func SaveSignedConfig(root string, cfg RuntimeConfig) error {
	senDir := filepath.Join(root, ".sen")
	if err := os.MkdirAll(senDir, 0o755); err != nil {
		return err
	}
	// Lấy khóa trước khi ghi: không xác định được thư mục khóa thì không ghi gì (tránh để lại config không có chữ ký).
	key, err := EnsureProjectHMACKey(root)
	if err != nil {
		return err
	}
	release, err := acquireConfigLock(senDir)
	if err != nil {
		return err
	}
	defer release()
	// Số thế hệ mới luôn lớn hơn mọi thế hệ đã thấy (bản sao đã ký, config trên đĩa, giá trị bên gọi), tính trong khóa ghi
	// nên hai lần lưu không bao giờ trùng thế hệ (review delta, D2).
	cfg.ConfigGeneration = nextConfigGeneration(root, cfg.ConfigGeneration)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := WriteFileAtomic(filepath.Join(senDir, "config.json"), data, 0o644); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(senDir, "config.sha256"), []byte(sha256HexBytes(data)+"\n"), 0o644); err != nil {
		return err
	}
	mac := ComputeHMAC(data, key)
	if err := WriteFileAtomic(filepath.Join(senDir, "config.hmac"), []byte(mac+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeSignedConfigBackup(root, data, key); err != nil {
		return err
	}
	return writeConfigGenerationMarker(root, cfg.ConfigGeneration, key)
}

// configGenMarkerPayload là dữ liệu được ký cho dấu thế hệ cao nhất ngoài workspace (gắn đường dẫn dự án).
func configGenMarkerPayload(root string, gen int64) []byte {
	return []byte(fmt.Sprintf("configgen:v1|%s|%d", PathKey(canonicalProjectPath(root)), gen))
}

// ConfigGenerationMarkerPath trả về đường dẫn dấu thế hệ cấu hình cao nhất (`<hash>.config.gen`) cạnh khóa HMAC dự án.
func ConfigGenerationMarkerPath(root string) (string, error) {
	keyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(keyPath, filepath.Ext(keyPath)) + ".config.gen", nil
}

// writeConfigGenerationMarker ghi "v1:<thế hệ>:<hmac>" ra ngoài workspace (review lần cuối, R1). Dấu này cho biết dự án đã
// từng được lưu với số thế hệ: từ đó config không có thế hệ không còn được chấp nhận im lặng, kể cả khi agent xóa bản sao.
func writeConfigGenerationMarker(root string, gen int64, key []byte) error {
	path, err := ConfigGenerationMarkerPath(root)
	if err != nil {
		return err
	}
	if cur, ok, _ := readConfigGenerationMarker(root, key); ok && cur > gen {
		gen = cur
	}
	sig := ComputeHMAC(configGenMarkerPayload(root, gen), key)
	return WriteFileAtomic(path, []byte(fmt.Sprintf("v1:%d:%s\n", gen, sig)), 0o600)
}

// readConfigGenerationMarker đọc dấu thế hệ: ok=false, err=nil khi vắng; err khác nil khi hỏng định dạng/chữ ký (tamper).
func readConfigGenerationMarker(root string, key []byte) (int64, bool, error) {
	path, err := ConfigGenerationMarkerPath(root)
	if err != nil {
		return 0, false, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("cannot read the signed config generation marker: %w (tampering suspected)", err)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ":")
	if len(parts) != 3 || parts[0] != "v1" {
		return 0, false, fmt.Errorf("signed config generation marker has an unknown format (tampering detected)")
	}
	gen, pErr := strconv.ParseInt(parts[1], 10, 64)
	if pErr != nil || gen < 1 || !VerifyHMAC(configGenMarkerPayload(root, gen), key, parts[2]) {
		return 0, false, fmt.Errorf("signed config generation marker HMAC mismatch (tampering detected)")
	}
	return gen, true, nil
}

// v1101AutonomyMirrorExists báo bản sao tự hành ngoài workspace có định dạng `v2:` (chỉ v1.10.1 trở lên ghi): thêm một dấu vết
// rằng dự án đã chạy v1.10.1 khi cả bản sao config lẫn dấu thế hệ đều bị xóa (không cần chữ ký: chỉ dùng để fail-closed).
func v1101AutonomyMirrorExists(root string) bool {
	keyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(strings.TrimSuffix(keyPath, filepath.Ext(keyPath)) + ".autonomy")
	return err == nil && strings.HasPrefix(strings.TrimSpace(string(raw)), "v2:")
}

// ConfigGenerationMarkerExists báo dấu thế hệ ngoài workspace còn tồn tại (dấu vết dự án đã được v1.10.1 lưu).
func ConfigGenerationMarkerExists(root string) bool {
	path, err := ConfigGenerationMarkerPath(root)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

// configBackupPayload là dữ liệu được ký cho bản sao cấu hình ngoài workspace (gắn đường dẫn dự án để không dùng chéo dự án).
func configBackupPayload(root string, raw []byte) []byte {
	return append([]byte("configbak:v1|"+PathKey(canonicalProjectPath(root))+"|"), raw...)
}

// ConfigBackupPath trả về đường dẫn bản sao cấu hình đã ký cạnh khóa HMAC của dự án (ngoài workspace).
func ConfigBackupPath(root string) (string, error) {
	keyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(keyPath, filepath.Ext(keyPath)) + ".config.bak", nil
}

// writeSignedConfigBackup ghi "v1:<hmac>\n<config.json>" vào bản sao ngoài workspace: vừa là bằng chứng dự án đã từng có
// cấu hình ký (xóa cả 3 tệp trong .sen không xóa được dấu vết), vừa là bản tốt gần nhất cho `sen status --repair-config`.
func writeSignedConfigBackup(root string, raw, key []byte) error {
	path, err := ConfigBackupPath(root)
	if err != nil {
		return err
	}
	sig := ComputeHMAC(configBackupPayload(root, raw), key)
	return WriteFileAtomic(path, append([]byte("v1:"+sig+"\n"), raw...), 0o600)
}

// ReadSignedConfigBackup đọc bản sao cấu hình ngoài workspace và chỉ trả về khi chữ ký HMAC khớp khóa hiện có của dự án.
func ReadSignedConfigBackup(root string) (*RuntimeConfig, []byte, error) {
	path, err := ConfigBackupPath(root)
	if err != nil {
		return nil, nil, err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	nl := strings.IndexByte(string(blob), '\n')
	if nl < 0 || !strings.HasPrefix(string(blob[:nl]), "v1:") {
		return nil, nil, fmt.Errorf("config backup has an unknown format")
	}
	sig, raw := strings.TrimPrefix(strings.TrimSpace(string(blob[:nl])), "v1:"), blob[nl+1:]
	key, err := readExistingProjectHMACKey(root)
	if err != nil {
		return nil, nil, err
	}
	if !VerifyHMAC(configBackupPayload(root, raw), key, sig) {
		return nil, nil, fmt.Errorf("config backup HMAC signature mismatch")
	}
	var cfg RuntimeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("config backup is not valid JSON: %w", err)
	}
	return &cfg, raw, nil
}

// configGenerationOf đọc số thế hệ trong JSON cấu hình (0 khi vắng hoặc không đọc được, tức do Sen trước v1.10.1 ghi).
func configGenerationOf(raw []byte) int64 {
	var g struct {
		ConfigGeneration int64 `json:"config_generation"`
	}
	if json.Unmarshal(raw, &g) != nil || g.ConfigGeneration < 0 {
		return 0
	}
	return g.ConfigGeneration
}

// nextConfigGeneration trả về thế hệ kế tiếp: lớn hơn thế hệ của bản sao ngoài workspace, của config trên đĩa và của bên gọi.
// Chữ ký không được kiểm ở đây: số thế hệ bị thổi phồng chỉ làm thế hệ kế tiếp lớn hơn, không hạ được kiểm tra phát lại.
func nextConfigGeneration(root string, callerGen int64) int64 {
	top := callerGen
	// Lấy thế hệ cao nhất trong ba nguồn (config hiện tại, bản sao đã ký, dấu thế hệ) để lần lưu mới luôn lớn hơn mọi dấu vết.
	if raw, err := os.ReadFile(filepath.Join(root, ".sen", "config.json")); err == nil {
		if g := configGenerationOf(raw); g > top {
			top = g
		}
	}
	if path, err := ConfigBackupPath(root); err == nil {
		if blob, rErr := os.ReadFile(path); rErr == nil {
			if nl := bytes.IndexByte(blob, '\n'); nl >= 0 {
				if g := configGenerationOf(blob[nl+1:]); g > top {
					top = g
				}
			}
		}
	}
	if mpath, err := ConfigGenerationMarkerPath(root); err == nil {
		if raw, rErr := os.ReadFile(mpath); rErr == nil {
			if parts := strings.Split(strings.TrimSpace(string(raw)), ":"); len(parts) == 3 {
				if g, pErr := strconv.ParseInt(parts[1], 10, 64); pErr == nil && g > top {
					top = g
				}
			}
		}
	}
	if top < 0 {
		top = 0
	}
	return top + 1
}

// ErrConfigGenerationMissing báo config có chữ ký hợp lệ nhưng không có số thế hệ, trong khi dự án đã từng được lưu với số thế
// hệ (review lần cuối, R1). Không phân biệt được "Sen cũ hơn vừa ghi" với "config cũ bị chép lại", nên thông báo trung tính và
// fail-closed tới khi người dùng tự xem khác biệt bằng `sen status --repair-config`.
var ErrConfigGenerationMissing = errors.New(".sen/config.json is validly signed but has no config generation, although this project was already saved by Sen v1.10.1 or later: it was written by an older Sen (for example an old hook on PATH) or an older config was copied back. Review it yourself in an interactive terminal with `sen status --repair-config` (add --keep-current to keep the current file)")

// ErrConfigTrailMissing báo một trong hai dấu vết đã ký ngoài workspace (bản sao config, dấu thế hệ) bị mất trong khi dấu còn
// lại hoặc chính config cho thấy dự án đã được v1.10.1 lưu: coi như xóa trộm, fail-closed.
var ErrConfigTrailMissing = errors.New("the signed config backup or generation marker next to the Sen project key is missing although this project was already saved by Sen v1.10.1 or later (deleted; tampering suspected). Review it yourself in an interactive terminal with `sen status --repair-config`")

// ReadHMACValidConfig đọc .sen/config.json chỉ khi tệp băm và chữ ký HMAC khớp khóa dự án, BỎ QUA kiểm tra thế hệ/bản sao.
// Chỉ dùng cho `sen status --repair-config --keep-current` (người dùng ở terminal đã xem khác biệt và chọn giữ tệp hiện tại).
func ReadHMACValidConfig(root string) (*RuntimeConfig, error) {
	raw, err := os.ReadFile(filepath.Join(root, ".sen", "config.json"))
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf(".sen/config.json is missing or empty")
	}
	// Hai lớp kiểm: tệp băm SHA-256 phải khớp nội dung, rồi chữ ký HMAC phải khớp khóa dự án ngoài workspace.
	sum, err := os.ReadFile(filepath.Join(root, ".sen", "config.sha256"))
	if err != nil || strings.TrimSpace(string(sum)) != sha256HexBytes(raw) {
		return nil, fmt.Errorf(".sen/config.json integrity hash does not match")
	}
	sig, err := os.ReadFile(filepath.Join(root, ".sen", "config.hmac"))
	if err != nil {
		return nil, fmt.Errorf(".sen/config.hmac is missing")
	}
	key, err := readExistingProjectHMACKey(root)
	if err != nil || !VerifyHMAC(raw, key, string(sig)) {
		return nil, fmt.Errorf(".sen/config.json HMAC signature does not match the project key")
	}
	var cfg RuntimeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("invalid .sen/config.json: %w", err)
	}
	return &cfg, nil
}

// ErrConfigReplayed báo .sen/config.json có chữ ký hợp lệ nhưng mang số thế hệ không mới hơn bản đã lưu gần nhất (bộ 3 tệp
// cũ hơn bị chép lại).
var ErrConfigReplayed = errors.New(".sen/config.json is validly signed but differs from the last signed save and carries an older or equal config generation (an older signed config was copied back: replayed config, tampering detected)")

// checkConfigMatchesSignedBackup đối chiếu config.json với hai dấu vết đã ký ngoài workspace: bản sao config và dấu thế hệ cao
// nhất (review lần cuối, R1):
//   - vắng cả hai: config không có thế hệ -> chấp nhận (dự án v1.10.0, lần nâng cấp đầu thật); config CÓ thế hệ -> dấu vết đã
//     bị xóa -> ErrConfigTrailMissing;
//   - hỏng chữ ký/định dạng một trong hai -> tamper;
//   - chỉ còn một trong hai -> ErrConfigTrailMissing (xóa bản sao rồi phát lại vẫn bị bắt nhờ dấu thế hệ, và ngược lại);
//   - config không có thế hệ trong khi đã từng có thế hệ ≥1 -> ErrConfigGenerationMissing (trung tính, fail-closed);
//   - thế hệ nhỏ hơn dấu thế hệ, hoặc không mới hơn bản sao mà nội dung khác -> ErrConfigReplayed;
//   - trùng bản sao, hoặc thế hệ lớn hơn mọi dấu vết (lần lưu bị ngắt trước khi kịp ghi dấu vết) -> hợp lệ.
func checkConfigMatchesSignedBackup(root string, raw, key []byte) error {
	path, err := ConfigBackupPath(root)
	if err != nil {
		return nil
	}
	markGen, hasMark, mErr := readConfigGenerationMarker(root, key)
	if mErr != nil {
		return mErr
	}
	gotGen := configGenerationOf(raw)
	blob, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if !hasMark && gotGen == 0 && !v1101AutonomyMirrorExists(root) {
			return nil
		}
		return ErrConfigTrailMissing
	}
	if err != nil {
		return fmt.Errorf("cannot read the signed config backup: %w (tampering suspected)", err)
	}
	nl := bytes.IndexByte(blob, '\n')
	if nl < 0 || !bytes.HasPrefix(blob, []byte("v1:")) {
		return fmt.Errorf("signed config backup has an unknown format (tampering detected)")
	}
	sig, bak := strings.TrimPrefix(strings.TrimSpace(string(blob[:nl])), "v1:"), blob[nl+1:]
	if !VerifyHMAC(configBackupPayload(root, bak), key, sig) {
		return fmt.Errorf("signed config backup HMAC mismatch (tampering detected)")
	}
	// Bản sao hợp lệ: so thế hệ của config với mốc cao nhất (bản sao, dấu thế hệ) để phát hiện mất dấu vết hoặc phát lại.
	bakGen := configGenerationOf(bak)
	if !hasMark && bakGen > 0 {
		return ErrConfigTrailMissing
	}
	hwm := bakGen
	if markGen > hwm {
		hwm = markGen
	}
	switch {
	case gotGen == 0 && hwm >= 1:
		return ErrConfigGenerationMissing
	case gotGen > 0 && gotGen < markGen:
		return ErrConfigReplayed
	case bytes.Equal(bak, raw):
		return nil
	case gotGen == 0 || gotGen > hwm:
		return nil
	}
	return ErrConfigReplayed
}

// ConfigBackupExists báo bản sao cấu hình hoặc dấu thế hệ ngoài workspace còn tồn tại (không cần chữ ký hợp lệ: chỉ dùng làm
// dấu vết dự án đã được v1.10.1 lưu; xóa một trong hai vẫn còn dấu kia).
func ConfigBackupExists(root string) bool {
	path, err := ConfigBackupPath(root)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil || ConfigGenerationMarkerExists(root)
}

// readExistingProjectHMACKey đọc khóa HMAC hiện có CHỈ từ thư mục khóa ngoài workspace (đường dẫn chuẩn EvalSymlinks, hoặc
// đường dẫn Junction cũ được tự đồng bộ). Không bao giờ nhận .sen/.secret_key trong dự án hay ở thư mục cha: agent tự ghi được
// tệp đó kèm config tự ký để bật tự hành mà không cần chạm thư mục khóa.
func readExistingProjectHMACKey(root string) ([]byte, error) {
	// Bước 1: Kiểm tra khóa tại đường dẫn vật lý đã phân giải EvalSymlinks.
	osKeyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		// Không xác định được thư mục khóa ngoài workspace -> không tin khóa nào trong workspace (fail-closed).
		return nil, err
	}
	if key, rErr := os.ReadFile(osKeyPath); rErr == nil && len(key) >= 32 {
		return key, nil
	}
	// Bước 2: Hỗ trợ tự động sao chép khóa cũ sinh từ đường dẫn qua Junction trước khi có EvalSymlinks.
	if rawKeyPath, rawErr := rawProjectHMACKeyPath(root); rawErr == nil && rawKeyPath != "" && rawKeyPath != osKeyPath {
		if key, rErr := os.ReadFile(rawKeyPath); rErr == nil && len(key) >= 32 {
			if osKeyPath != "" {
				_ = WriteFileAtomic(osKeyPath, key, 0o600)
			}
			return key, nil
		}
	}
	return nil, fmt.Errorf("project HMAC key missing")
}

// sha256HexBytes tính mã băm SHA-256 dạng chuỗi thập lục phân viết thường.
func sha256HexBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ShortHash cắt an toàn tiền tố 12 ký tự của mã băm để hiển thị mà không bao giờ gây panic.
func ShortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// WriteLedgerAnchor ký HMAC-SHA256 mốc đầu chuỗi của bảng evidence và ssds_governance vào .sen/ledger.hmac bằng khóa OS-level.
func WriteLedgerAnchor(root, lastEvidenceHash, lastGovernanceHash string) error {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	key, err := EnsureProjectHMACKey(root)
	if err != nil {
		return err
	}
	payload := fmt.Sprintf("ev=%s|gov=%s", strings.TrimSpace(lastEvidenceHash), strings.TrimSpace(lastGovernanceHash))
	mac := ComputeHMAC([]byte(payload), key)
	anchorPath := filepath.Join(root, ".sen", "ledger.hmac")
	if err := os.MkdirAll(filepath.Dir(anchorPath), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(anchorPath, []byte(mac+"\n"), 0o600)
}

// VerifyLedgerAnchor xác thực chữ ký HMAC của mốc đầu chuỗi evidence & ssds_governance để chống tính lại toàn chuỗi SHA-256 trái phép.
func VerifyLedgerAnchor(root, lastEvidenceHash, lastGovernanceHash string) error {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	anchorPath := filepath.Join(root, ".sen", "ledger.hmac")
	sigBytes, err := os.ReadFile(anchorPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	key, kErr := readExistingProjectHMACKey(root)
	if kErr != nil {
		return fmt.Errorf("ledger HMAC anchor present but project key missing (tampering detected)")
	}
	payload := fmt.Sprintf("ev=%s|gov=%s", strings.TrimSpace(lastEvidenceHash), strings.TrimSpace(lastGovernanceHash))
	if !VerifyHMAC([]byte(payload), key, string(sigBytes)) {
		return fmt.Errorf("ledger HMAC anchor mismatch (state.db hash chain was rewritten outside Sen)")
	}
	return nil
}

// ProjectHMACKeyExists báo khóa HMAC cấp OS của dự án còn đọc được (không tự sinh khóa mới); dùng cho cổng fail-closed khi khóa bị xóa.
func ProjectHMACKeyExists(root string) bool {
	_, err := readExistingProjectHMACKey(root)
	return err == nil
}

// ComputeProjectMirrorHMAC tính chữ ký HMAC-SHA256 cho tệp bản sao trạng thái ngoài workspace gắn chặt đường dẫn dự án đã chuẩn hóa.
func ComputeProjectMirrorHMAC(root, label, value string) (string, error) {
	key, err := EnsureProjectHMACKey(root)
	if err != nil {
		return "", err
	}
	payload := fmt.Sprintf("mirror:v2|%s|%s|%s", strings.TrimSpace(label), strings.TrimSpace(value), PathKey(canonicalProjectPath(root)))
	return ComputeHMAC([]byte(payload), key), nil
}

// VerifyProjectMirrorHMAC xác thực chữ ký HMAC của tệp bản sao ngoài workspace bằng khóa sẵn có (không tự sinh khóa mới khi đọc).
func VerifyProjectMirrorHMAC(root, label, value, sig string) bool {
	key, err := readExistingProjectHMACKey(root)
	if err != nil {
		return false
	}
	payload := fmt.Sprintf("mirror:v2|%s|%s|%s", strings.TrimSpace(label), strings.TrimSpace(value), PathKey(canonicalProjectPath(root)))
	return VerifyHMAC([]byte(payload), key, sig)
}

// RekeyLegacyHMAC ký lại .sen/config.hmac và .sen/ledger.hmac cho dự án nâng cấp từ v1.2 hoặc đổi thư mục khi SHA-256 và chuỗi SQLite còn nguyên vẹn.
func RekeyLegacyHMAC(root string, st *storage.Store) error {
	cfgPath := filepath.Join(root, ".sen", "config.json")
	sumPath := filepath.Join(root, ".sen", "config.sha256")
	raw, err := os.ReadFile(cfgPath)
	if err != nil || len(raw) == 0 {
		return fmt.Errorf(".sen/config.json missing or empty; run `sen init` first")
	}
	sumBytes, sErr := os.ReadFile(sumPath)
	if sErr != nil {
		return fmt.Errorf(".sen/config.sha256 missing (cannot verify legacy config integrity)")
	}
	// Xác thực tệp cấu hình gốc khớp hoàn toàn SHA-256 để chống chỉnh sửa lén trước khi ký lại HMAC.
	if strings.TrimSpace(string(sumBytes)) != sha256HexBytes(raw) {
		return fmt.Errorf(".sen/config.json integrity hash mismatch (tampering detected; rekey refused; run `sen status --repair-config` in an interactive terminal)")
	}
	// Dự án v1.2 còn khóa .sen/.secret_key: chỉ đường này (người dùng gõ ở terminal) mới được chuyển khóa đó ra thư mục khóa OS.
	if _, err := MigrateLegacySecretKey(root); err != nil {
		return err
	}
	if st != nil {
		if err := st.VerifyEvidenceChain(); err != nil {
			return fmt.Errorf("evidence hash-chain violation (rekey refused): %w", err)
		}
		if err := st.VerifyGovernanceChain(); err != nil {
			return fmt.Errorf("governance hash-chain violation (rekey refused): %w", err)
		}
	}
	var cfg RuntimeConfig
	if jErr := json.Unmarshal(raw, &cfg); jErr != nil {
		return fmt.Errorf("invalid .sen/config.json: %w", jErr)
	}
	if cfg.Version == "" || cfg.Version == "1.0" || cfg.Version == "1.1" || cfg.Version == "1.2" || cfg.Version == "1.3" {
		cfg.Version = "1.4"
	}
	if err := SaveSignedConfig(root, cfg); err != nil {
		return err
	}
	if st != nil {
		if lastEv, e1 := st.LastEvidenceHash(); e1 == nil {
			if lastGov, e2 := st.LastGovernanceHash(); e2 == nil {
				if err := WriteLedgerAnchor(root, lastEv, lastGov); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
