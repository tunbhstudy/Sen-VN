// Tệp config.go hợp nhất toàn bộ logic đọc, ghi và ký HMAC-SHA256 cho .sen/config.json với khóa bí mật lưu ngoài workspace.
package workspace

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

// TrustedUserHomeDir trả về thư mục home phân giải qua API hồ sơ của hệ điều hành (không đọc USERPROFILE/HOME do tiến trình con tự đặt).
func TrustedUserHomeDir() (string, error) {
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

// EnsureProjectHMACKey đọc hoặc sinh mới khóa bí mật HMAC 32-byte tại thư mục user của OS (tự động di chuyển khóa cũ từ .sen/.secret_key).
func EnsureProjectHMACKey(root string) ([]byte, error) {
	osKeyPath, err := ProjectHMACKeyPath(root)
	if err != nil {
		return nil, err
	}
	if key, rErr := os.ReadFile(osKeyPath); rErr == nil && len(key) >= 32 {
		return key, nil
	}

	// Tương thích ngược: tự động di chuyển khóa cũ từ .sen/.secret_key ra ngoài workspace nếu tồn tại.
	legacyPath := filepath.Join(root, ".sen", ".secret_key")
	if legacyPath != osKeyPath {
		if legacyKey, lErr := os.ReadFile(legacyPath); lErr == nil && len(legacyKey) >= 32 {
			if mErr := os.MkdirAll(filepath.Dir(osKeyPath), 0o700); mErr == nil {
				if wErr := os.WriteFile(osKeyPath, legacyKey, 0o600); wErr == nil {
					_ = os.Remove(legacyPath)
					return legacyKey, nil
				}
			}
			return legacyKey, nil
		}
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(osKeyPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(osKeyPath, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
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

// VerifySignedConfig kiểm tra nghiêm ngặt .sen/config.json, .sen/config.sha256 và bắt buộc .sen/config.hmac (chống hạ cấp HMAC).
func VerifySignedConfig(root string) (*RuntimeConfig, bool, error) {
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

	var cfg RuntimeConfig
	if jErr := json.Unmarshal(raw, &cfg); jErr != nil {
		return nil, true, fmt.Errorf("invalid .sen/config.json: %w", jErr)
	}
	return &cfg, true, nil
}

// SaveSignedConfig ghi .sen/config.json kèm chữ ký .sen/config.sha256 và .sen/config.hmac bằng khóa OS-level.
func SaveSignedConfig(root string, cfg RuntimeConfig) error {
	senDir := filepath.Join(root, ".sen")
	if err := os.MkdirAll(senDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(senDir, "config.json"), data, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(senDir, "config.sha256"), []byte(sha256HexBytes(data)+"\n"), 0o644); err != nil {
		return err
	}
	key, err := EnsureProjectHMACKey(root)
	if err != nil {
		return err
	}
	mac := ComputeHMAC(data, key)
	return os.WriteFile(filepath.Join(senDir, "config.hmac"), []byte(mac+"\n"), 0o600)
}

// readExistingProjectHMACKey đọc khóa HMAC hiện có (ưu tiên khóa chuẩn EvalSymlinks, tự đồng bộ từ đường dẫn Junction cũ hoặc .secret_key).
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
				_ = os.MkdirAll(filepath.Dir(osKeyPath), 0o700)
				_ = os.WriteFile(osKeyPath, key, 0o600)
			}
			return key, nil
		}
	}
	legacyPath := filepath.Join(root, ".sen", ".secret_key")
	key, err := os.ReadFile(legacyPath)
	if err != nil || len(key) < 32 {
		return nil, fmt.Errorf("project HMAC key missing")
	}
	return key, nil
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
	return os.WriteFile(anchorPath, []byte(mac+"\n"), 0o600)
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
	payload := fmt.Sprintf("mirror:v1|%s|%s|%s", strings.TrimSpace(label), strings.TrimSpace(value), PathKey(canonicalProjectPath(root)))
	return ComputeHMAC([]byte(payload), key), nil
}

// VerifyProjectMirrorHMAC xác thực chữ ký HMAC của tệp bản sao ngoài workspace bằng khóa sẵn có (không tự sinh khóa mới khi đọc).
func VerifyProjectMirrorHMAC(root, label, value, sig string) bool {
	key, err := readExistingProjectHMACKey(root)
	if err != nil {
		return false
	}
	payload := fmt.Sprintf("mirror:v1|%s|%s|%s", strings.TrimSpace(label), strings.TrimSpace(value), PathKey(canonicalProjectPath(root)))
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
		return fmt.Errorf(".sen/config.json integrity hash mismatch (tampering detected; rekey refused)")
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
