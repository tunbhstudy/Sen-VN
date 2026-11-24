// Tệp agy_lang.go cung cấp cơ chế nhận diện, lưu bền vững ngôn ngữ người dùng và bơm chỉ thị chống lãng quên giải thích trong lúc thực thi.
package bridge

import (
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/developerfs0110/Sen-VN/internal/workspace"
)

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

// BuildNarrationLanguageDirective tạo chỉ thị ngắn (~25 token) gắn cuối cửa sổ ngữ cảnh để khóa ngôn ngữ và yêu cầu giải thích trong lúc thực thi.
func BuildNarrationLanguageDirective(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "vi":
		return "[SEN NGÔN NGỮ=vi | GIẢI THÍCH=BẬT] Mọi phản hồi, hỏi xác nhận và menu chọn bước phải 100% bằng tiếng Việt (cấm trộn tiếng Anh hay chép nguyên văn menu skill tiếng Anh; chỉ giữ nguyên tên lệnh/đường dẫn/mã kỹ thuật). Trước mỗi bước sửa mã hoặc chạy lệnh quan trọng, báo ngắn 1-2 câu: đang làm gì, tại sao và chạm tệp nào."
	case "en":
		return "[SEN LANG=en | NARRATION=ON] Keep all replies, confirmations, and menus 100% in English without mixing languages. Before significant code edits or commands, briefly explain in 1-2 sentences what you are doing, why, and which files are touched."
	default:
		return "[SEN LANG=auto | NARRATION=ON] Mirror the user's language 100% (never mix languages or paste foreign-language skill menus). Before significant edits or commands, briefly narrate what you are doing, why, and which files are touched."
	}
}
