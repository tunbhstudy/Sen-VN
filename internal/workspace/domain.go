// Tệp domain.go quản lý nhận diện chuyên ngành dự án (DomainProfile) và chốt chặn vòng lặp sửa lỗi (Quarantine <= 3 vòng).
package workspace

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/developerfs0110/Sen-VN/internal/storage"
)

const (
	// CurrentVersion định danh phiên bản phát hành chính thức của Sen-VN.
	CurrentVersion = "1.10.1"
	// DefaultSSDSVersion định danh phiên bản tiêu chuẩn SEN-STD-SDLC-001 mặc định ghim cho dự án mới.
	DefaultSSDSVersion = "1.1.0"
	// MaxRepairRounds giới hạn tối đa 3 lần chạy verify thất bại liên tiếp trước khi kích hoạt cách ly (Quarantine).
	MaxRepairRounds = 3
)

// domainMarkers gom nhóm các dấu hiệu tệp tin để phân loại chuyên ngành của workspace.
type domainMarkers struct {
	video bool
	media bool
	web   bool
	code  bool
	docs  bool
}

// ValidateDomainProfile kiểm tra và chuẩn hóa giá trị --profile thuộc tập auto, code, web, web-public, web-internal, video, media, docs.
func ValidateDomainProfile(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "auto", nil
	}
	switch p {
	case "auto", "code", "web", "web-public", "web-internal", "video", "media", "docs":
		return p, nil
	default:
		return "", fmt.Errorf("invalid --profile %q: must be auto, code, web, web-public, web-internal, video, media, or docs", raw)
	}
}

// ResolveDomainProfile trả về chuyên ngành thực tế của dự án (tự động dò tìm nếu cấu hình đang đặt là auto hoặc rỗng).
func ResolveDomainProfile(root, configured string) string {
	norm := strings.ToLower(strings.TrimSpace(configured))
	switch norm {
	case "code", "web", "web-public", "web-internal", "video", "media", "docs":
		return norm
	default:
		return DetectDomainProfile(root)
	}
}

// IsWebPublicProfile trả về true khi dự án là web công khai (web hoặc web-public), cần SEO và lớp chống dò source mặc định.
func IsWebPublicProfile(profile string) bool {
	p := strings.ToLower(strings.TrimSpace(profile))
	return p == "web" || p == "web-public"
}

// IsCodeOrWebProfile trả về true khi dự án thuộc nhóm có mã nguồn (code, web, web-public, web-internal hoặc rỗng).
func IsCodeOrWebProfile(profile string) bool {
	p := strings.ToLower(strings.TrimSpace(profile))
	return p == "" || p == "code" || p == "web" || p == "web-public" || p == "web-internal"
}

// DetectDomainProfile quét nhanh cấu trúc thư mục và phần mở rộng tệp để tự động nhận diện chuyên ngành dự án.
func DetectDomainProfile(root string) string {
	if strings.TrimSpace(root) == "" {
		return "code"
	}
	var m domainMarkers
	scanned := 0
	_ = filepath.WalkDir(root, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || fullPath == root {
			return nil
		}
		nameLower := strings.ToLower(d.Name())
		if d.IsDir() {
			if ignoredDirs[nameLower] {
				return filepath.SkipDir
			}
			if rawMediaDirNames[nameLower] {
				m.video = true
			}
			return nil
		}
		scanned++
		if scanned > 600 {
			return fs.SkipAll
		}
		classifyFileForDomain(nameLower, &m)
		return nil
	})
	switch {
	case m.video && !m.code && !m.web:
		return "video"
	case m.media && !m.code && !m.web:
		return "media"
	case m.web:
		return "web"
	case m.code:
		return "code"
	case m.video:
		return "video"
	case m.docs:
		return "docs"
	default:
		return "code"
	}
}

// classifyFileForDomain cập nhật các cờ nhận diện chuyên ngành dựa trên tên tệp và phần mở rộng.
func classifyFileForDomain(nameLower string, m *domainMarkers) {
	ext := strings.ToLower(filepath.Ext(nameLower))
	switch {
	case nameLower == "index.html" || nameLower == "pubspec.yaml" || nameLower == "angular.json" ||
		strings.HasPrefix(nameLower, "vite.config.") || strings.HasPrefix(nameLower, "next.config.") ||
		strings.HasPrefix(nameLower, "nuxt.config.") || strings.HasPrefix(nameLower, "svelte.config."):
		m.web = true
	case nameLower == "go.mod" || nameLower == "package.json" || nameLower == "pyproject.toml" ||
		nameLower == "cargo.toml" || nameLower == "requirements.txt" || nameLower == "pom.xml":
		m.code = true
	}
	switch ext {
	case ".mp4", ".mov", ".mkv", ".avi", ".webm", ".srt", ".ass", ".prproj", ".drp":
		m.video = true
	case ".psd", ".blend", ".xcf", ".ai", ".wav", ".flac":
		m.media = true
	case ".tsx", ".jsx", ".vue", ".svelte":
		m.web = true
	case ".go", ".py", ".rs", ".cs", ".java", ".ts", ".js", ".cpp", ".c":
		m.code = true
	case ".md", ".mdx", ".docx", ".rst", ".tex", ".pdf":
		m.docs = true
	}
}

// QuarantineResetPath trả về đường dẫn tệp dấu mở khóa vòng lặp sửa lỗi cho một task cụ thể trong .sen/.
func QuarantineResetPath(root, taskID string) string {
	return filepath.Join(root, ".sen", "quarantine_reset_"+taskID)
}

// WriteQuarantineReset ghi mốc seq hiện tại kèm chữ ký HMAC-SHA256 vào .sen/quarantine_reset_<taskID> khi User duyệt (--approve).
func WriteQuarantineReset(st *storage.Store, root, taskID string) error {
	if err := ValidateTaskID(taskID); err != nil {
		return err
	}
	maxSeq, err := st.MaxEvidenceSeq()
	if err != nil {
		return err
	}
	key, err := EnsureProjectHMACKey(root)
	if err != nil {
		return err
	}
	payload := fmt.Sprintf("task=%s|seq=%d", taskID, maxSeq)
	mac := ComputeHMAC([]byte(payload), key)
	p := QuarantineResetPath(root, taskID)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(fmt.Sprintf("seq=%d\nhmac=%s\n", maxSeq, mac)), 0o600)
}

// ClearQuarantineReset dọn tệp dấu mở khóa sau khi task đã được verify thành công hoặc được hoàn tác (undo).
func ClearQuarantineReset(root, taskID string) {
	if root == "" || taskID == "" {
		return
	}
	_ = os.Remove(QuarantineResetPath(root, taskID))
}

// ActiveFailedVerifyCount trả về số lần verify lỗi liên tiếp trong chu kỳ hiện tại (tính từ sau lần mở khóa có chữ ký HMAC hợp lệ).
func ActiveFailedVerifyCount(st *storage.Store, root, taskID string) (int, error) {
	if st == nil || taskID == "" {
		return 0, nil
	}
	afterSeq := readQuarantineResetSeq(root, taskID)
	return st.CountConsecutiveFailedEvidenceSince(taskID, afterSeq)
}

// ConsumeQuarantineResetForAttempt trả về số lỗi liên tiếp sau mốc reset đã xác thực HMAC.
func ConsumeQuarantineResetForAttempt(st *storage.Store, root, taskID string) (int, error) {
	if st == nil || taskID == "" {
		return 0, nil
	}
	afterSeq := readQuarantineResetSeq(root, taskID)
	return st.CountConsecutiveFailedEvidenceSince(taskID, afterSeq)
}

// readQuarantineResetSeq đọc và xác thực HMAC mốc seq từ .sen/quarantine_reset_<taskID> (chặn tạo file rỗng/giả mạo để vượt Quarantine).
func readQuarantineResetSeq(root, taskID string) int64 {
	if root == "" || taskID == "" {
		return 0
	}
	raw, err := os.ReadFile(QuarantineResetPath(root, taskID))
	if err != nil {
		return 0
	}
	var seqVal int64 = -1
	var sigHex string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "seq=") {
			if n, pErr := strconv.ParseInt(strings.TrimPrefix(line, "seq="), 10, 64); pErr == nil && n >= 0 {
				seqVal = n
			}
		} else if strings.HasPrefix(line, "hmac=") {
			sigHex = strings.TrimSpace(strings.TrimPrefix(line, "hmac="))
		}
	}
	if seqVal < 0 || sigHex == "" {
		return 0
	}
	key, kErr := readExistingProjectHMACKey(root)
	if kErr != nil {
		return 0
	}
	payload := fmt.Sprintf("task=%s|seq=%d", taskID, seqVal)
	if !VerifyHMAC([]byte(payload), key, sigHex) {
		return 0
	}
	return seqVal
}
