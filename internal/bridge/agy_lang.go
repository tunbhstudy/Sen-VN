// Tệp agy_lang.go cung cấp cơ chế nhận diện, lưu bền vững ngôn ngữ người dùng và bơm chỉ thị chống lãng quên giải thích trong lúc thực thi.
package bridge

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

// reMultiPartListItem nhận diện các dòng danh sách đánh số hoặc gạch đầu dòng (1., 2), a., -, *) trong câu nhắc đa mục.
var reMultiPartListItem = regexp.MustCompile(`(?m)^\s*(?:\d+[.)]|[a-zA-Z][.)]|[-*•])\s+\S`)

// narrationRefreshInterval quy định chu kỳ bơm nhắc lại chỉ thị ngôn ngữ/giải thích sau mỗi 6 lượt gọi tool trong một tác vụ dài.
const narrationRefreshInterval = 6

// viDiacriticRunes liệt kê tập ký tự có dấu đặc trưng của tiếng Việt để phân biệt tức thì không cần mô hình ngôn ngữ ngoài.
const viDiacriticRunes = "ăâđêôơưàáảãạằắẳẵặầấẩẫậèéẻẽẹềếểễệìíỉĩịòóỏõọồốổỗộờớởỡợùúủũụừứửữựỳýỷỹỵ"

// viUnaccentedMarkers liệt kê các từ/cụm từ tiếng Việt không dấu thường gặp khi người dùng gõ nhanh không bỏ dấu.
var viUnaccentedMarkers = []string{
	"khong", "duoc", "toi", "giup", "kiem tra", "tai sao", "du an",
	"lam di", "cap nhat", "xoa", "sua", "tao", "nhung", "chua", "roi",
	"cho toi", "giai thich", "xem lai", "thu muc", "chay",
}

// DetectPromptLanguage phát hiện ngôn ngữ câu nhắc người dùng (trả về "vi", "en" hoặc "" khi chuỗi rỗng/chỉ chứa ký hiệu).
func DetectPromptLanguage(prompt string) string {
	trimmed := strings.TrimSpace(prompt)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	// 1. Có bất kỳ ký tự có dấu tiếng Việt nào -> kết luận chắc chắn là tiếng Việt ("vi").
	for _, r := range lower {
		if strings.ContainsRune(viDiacriticRunes, r) {
			return "vi"
		}
	}
	// 2. Nếu không có dấu, đếm các từ khóa tiếng Việt không dấu theo ranh giới từ để bắt trường hợp gõ không dấu.
	padded := " " + normalizeAlphaSpace(lower) + " "
	hits := 0
	for _, marker := range viUnaccentedMarkers {
		if strings.Contains(padded, " "+marker+" ") {
			hits++
			if hits >= 2 || marker == "lam di" || marker == "tai sao" || marker == "kiem tra" || marker == "giai thich" {
				return "vi"
			}
		}
	}
	// 3. Nếu chứa chữ cái Latin ASCII mà không khớp dấu hiệu tiếng Việt -> coi là tiếng Anh ("en").
	for _, r := range lower {
		if r >= 'a' && r <= 'z' {
			return "en"
		}
	}
	return ""
}

// normalizeAlphaSpace thay các ký tự không phải chữ/số bằng khoảng trắng đơn để dò ranh giới từ chính xác.
func normalizeAlphaSpace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// ReadConfiguredLanguage đọc tùy chọn response_language (auto|vi|en) từ cấu hình đã ký HMAC của dự án.
func ReadConfiguredLanguage(root string) string {
	if strings.TrimSpace(root) == "" {
		return "auto"
	}
	if cfg, exists, err := workspace.VerifySignedConfig(root); err == nil && exists && cfg != nil {
		if norm, nErr := workspace.NormalizeResponseLanguage(cfg.ResponseLanguage); nErr == nil {
			return norm
		}
	}
	return "auto"
}

// ResolveAndPersistLanguage xác định ngôn ngữ hiệu lực (ưu tiên cấu hình cứng, kế đến nhận diện prompt và lưu .sen/last_lang.txt để chống trôi).
func ResolveAndPersistLanguage(root, prompt, configured string) string {
	normCfg := strings.ToLower(strings.TrimSpace(configured))
	if normCfg == "vi" || normCfg == "en" {
		return normCfg
	}
	langFile := ""
	if strings.TrimSpace(root) != "" {
		langFile = filepath.Join(root, ".sen", "last_lang.txt")
	}
	// Nếu câu nhắc hiện tại nhận diện được ngôn ngữ rõ ràng -> cập nhật .sen/last_lang.txt nếu thư mục .sen đã tồn tại.
	if detected := DetectPromptLanguage(prompt); detected != "" {
		if langFile != "" {
			if info, err := os.Stat(filepath.Dir(langFile)); err == nil && info.IsDir() {
				_ = os.WriteFile(langFile, []byte(detected+"\n"), 0o644)
			}
		}
		return detected
	}
	// Khi lượt gọi không kèm câu nhắc mới (SessionStart hoặc lượt tool-call định kỳ) -> khôi phục ngôn ngữ đã ghim gần nhất.
	if langFile != "" {
		if b, err := os.ReadFile(langFile); err == nil {
			saved := strings.ToLower(strings.TrimSpace(string(b)))
			if saved == "vi" || saved == "en" {
				return saved
			}
		}
	}
	return "auto"
}

// DetectMultiPartOrQuestionPrompt nhận diện tin nhắn chứa nhiều mục yêu cầu (danh sách >= 2 mục) hoặc có câu hỏi cần trả lời toàn cảnh trước khi thực thi.
func DetectMultiPartOrQuestionPrompt(prompt string) bool {
	trimmed := strings.TrimSpace(prompt)
	if trimmed == "" {
		return false
	}
	// 1. Có từ 2 mục liệt kê trở lên (1. 2. 3., a. b., gạch đầu dòng).
	if len(reMultiPartListItem.FindAllString(trimmed, 2)) >= 2 {
		return true
	}
	// 2. Có dấu hỏi trực tiếp hoặc nội dung nhiều đoạn dài dễ gây hiệu ứng bỏ sót ý sau.
	if strings.Contains(trimmed, "?") {
		return true
	}
	return strings.Count(trimmed, "\n") >= 2 && len(trimmed) >= 120
}

// BuildNarrationLanguageDirective tạo chỉ thị ngắn gắn cuối cửa sổ ngữ cảnh để hiển thị phiên bản Sen, khóa ngôn ngữ, đọc toàn cảnh đa mục và giải thích trong lúc thực thi.
func BuildNarrationLanguageDirective(lang string) string {
	verTag := "[Sen-VN v" + workspace.CurrentVersion + "]"
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "vi":
		return verTag + " [SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT] Mỗi khi Sen được gọi trong phiên, luôn hiển thị nhãn phiên bản `" + verTag + "` ở đầu phản hồi để người dùng biết Sen đã kích hoạt và đang chạy phiên bản nào. Mọi phản hồi, hỏi xác nhận và menu chọn bước phải 100% bằng tiếng Việt (cấm trộn tiếng Anh hay chép nguyên văn menu skill tiếng Anh; chỉ giữ nguyên tên lệnh/đường dẫn/mã kỹ thuật). Luôn đọc toàn bộ các mục trong tin nhắn trước khi thực thi; trả lời đủ mọi câu hỏi và xác nhận ý hiểu cho tất cả các mục ngay đầu lượt (làm ngay phần đã chốt, dừng hỏi xác nhận phần yêu cầu mới/spec lớn). Với mọi lệnh chạy nền (không phải daemon), đặt `NotificationTimeoutSeconds: 600` (10 phút); nếu quá 10 phút vẫn chạy, kiểm tra log (`manage_task status`), nếu bị treo thì tự `kill`, tự động fix và tiếp tục (`<= 3` lần). Trước mỗi bước sửa mã hoặc chạy lệnh quan trọng, báo ngắn 1-2 câu: đang làm gì, tại sao và chạm tệp nào."
	case "en":
		return verTag + " [SEN LANG=en | NARRATION=ON] Whenever Sen is invoked, display `" + verTag + "` at the start of your reply so the user knows Sen is active and which version is running. Keep all replies, confirmations, and menus 100% in English without mixing languages. Read all items in the prompt first; answer every question and confirm understanding of every item upfront (execute agreed parts immediately, pause to confirm large new specs). For non-daemon background commands, set `NotificationTimeoutSeconds: 600` (10 min); if still running at 10 min, inspect logs via `manage_task status`, kill if stalled, auto-fix, and resume (`<= 3` rounds). Before significant code edits or commands, briefly explain in 1-2 sentences what you are doing, why, and which files are touched."
	default:
		return verTag + " [SEN LANG=auto | NARRATION=ON] Whenever Sen is invoked, display `" + verTag + "` at the start of your reply so the user knows Sen is active and which version is running. Mirror the user's language 100% (never mix languages or paste foreign-language skill menus). Read all items in the prompt first; answer every question and confirm understanding of every item upfront (execute agreed parts, pause to confirm large new specs). For non-daemon background commands, set `NotificationTimeoutSeconds: 600` (10 min); if stalled at 10 min, inspect logs, kill, auto-fix, and resume (`<= 3` rounds). Before significant edits or commands, briefly narrate what you are doing, why, and which files are touched."
	}
}

// BuildPromptNarrationDirective kết hợp chỉ thị ngôn ngữ/giải thích với nhắc nhở chế độ toàn cảnh Kiểu A khi câu nhắc có nhiều mục hoặc chứa câu hỏi.
func BuildPromptNarrationDirective(lang, prompt string) string {
	base := BuildNarrationLanguageDirective(lang)
	if !DetectMultiPartOrQuestionPrompt(prompt) {
		return base
	}
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "vi":
		return base + "\n[SEN ĐA MỤC / CÂU HỎI — TOÀN CẢNH KIỂU A] Tin nhắn có nhiều mục hoặc câu hỏi: PHẢI đọc hết từ đầu tới cuối trước khi gọi tool sửa mã; ngay ở phản hồi đầu tiên hãy trả lời toàn bộ câu hỏi và tóm tắt ý hiểu của TẤT CẢ các mục, thực thi ngay phần đã rõ/đã chốt nhưng DỪNG hỏi xác nhận trước khi viết mã cho yêu cầu mới/spec lớn."
	default:
		return base + "\n[SEN MULTI-PART / QUESTION — PANORAMIC MODE A] Prompt contains multiple items or questions: read EVERY item before editing code; in your opening response answer all questions and confirm understanding of ALL items, execute already-agreed parts immediately, and PAUSE for confirmation before coding large new specs."
	}
}
