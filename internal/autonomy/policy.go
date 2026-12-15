// Package autonomy cài đặt chế độ tự hành không ngắt quãng của Sen-VN v1.8.0: phân loại thao tác thuộc nhóm quyết định quan trọng (schema DB/xóa dữ liệu, bí mật, thanh toán, tự phê duyệt quản trị) để hoãn chờ người dùng, mọi thao tác khác được tự cho phép kèm nhật ký.
package autonomy

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Các nhóm quyết định bắt buộc chờ người dùng duyệt khi chạy tự hành.
const (
	CatNone       = ""
	CatDBSchema   = "DB_SCHEMA_OR_DATA_DELETE"
	CatSecret     = "SECRET"
	CatPayment    = "PAYMENT"
	CatGovernance = "GOVERNANCE_SELF_APPROVAL"
	// CatHumanControl là lệnh điều khiển dành riêng cho người (duyệt quyết định, bật/tắt tự hành): luôn hỏi trực tiếp, không bao giờ tự cho phép.
	CatHumanControl = "HUMAN_CONTROL"
)

// IsDeferredCategory trả về true nếu nhóm phải hoãn vào hàng chờ khi chạy tự hành.
func IsDeferredCategory(cat string) bool {
	switch cat {
	case CatDBSchema, CatSecret, CatPayment, CatGovernance:
		return true
	}
	return false
}

// EnvOverride trả về giá trị bật/tắt tự hành do bộ điều phối `sen mission` truyền cho tiến trình Harness con (rỗng nếu không đặt).
func EnvOverride() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SEN_AUTONOMY"))) {
	case "on", "1", "true":
		return "on"
	case "off", "0", "false":
		return "off"
	}
	return ""
}

// secretSafeNames là các tệp mẫu biến môi trường không chứa bí mật thật.
var secretSafeNames = map[string]bool{
	".env.example": true, ".env.sample": true, ".env.template": true, ".env.dist": true, ".env.defaults": true,
}

// secretFileNames là các tệp thường chứa token/mật khẩu thật.
var secretFileNames = map[string]bool{
	".dev.vars": true, ".npmrc": true, ".pypirc": true, ".netrc": true, "_netrc": true, ".pgpass": true,
	"id_ecdsa": true, "id_dsa": true, ".htpasswd": true, "master.key": true, "credentials.yml.enc": true,
}

// canonicalPath chuẩn hóa đường dẫn để phân loại: chữ thường, '/', bỏ luồng NTFS (:$DATA) và dấu chấm/khoảng trắng cuối thành phần, rồi path.Clean.
func canonicalPath(p string) string {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(p)))
	if norm == "" {
		return ""
	}
	parts := strings.Split(norm, "/")
	for i, comp := range parts {
		if len(comp) == 2 && comp[1] == ':' {
			continue
		}
		if idx := strings.IndexByte(comp, ':'); idx >= 0 {
			comp = comp[:idx]
		}
		if comp != "." && comp != ".." {
			comp = strings.TrimRight(comp, ". ")
		}
		parts[i] = comp
	}
	return path.Clean(strings.Join(parts, "/"))
}

// paymentTokens là các từ khóa nhận diện mã/tệp liên quan đến thanh toán, nạp/rút tiền.
var paymentTokens = []string{
	"payment", "billing", "checkout", "invoice", "stripe", "paypal", "vnpay", "momo", "zalopay",
	"braintree", "razorpay", "payos", "napas", "deposit", "withdraw", "refund", "payout",
}

// ClassifyPath phân loại một tệp sắp bị ghi/xóa theo đường dẫn (không đọc nội dung).
func ClassifyPath(rel string, deleting bool) string {
	norm := canonicalPath(rel)
	if norm == "" || norm == "." {
		return CatNone
	}
	base := path.Base(norm)
	ext := path.Ext(base)

	// Bước 1: Bí mật — .env* (trừ tệp mẫu), khóa/chứng chỉ, thư mục secrets, tệp credentials/service account, tệp token của trình quản lý gói/Cloudflare.
	if (strings.HasPrefix(base, ".env") && !secretSafeNames[base]) || secretFileNames[base] ||
		strings.HasPrefix(base, "secrets.") || base == "id_rsa" || base == "id_ed25519" ||
		ext == ".pem" || ext == ".key" || ext == ".p12" || ext == ".pfx" || ext == ".jks" || ext == ".keystore" ||
		strings.Contains("/"+norm, "/secrets/") || strings.HasPrefix(base, "credentials") || strings.HasPrefix(base, "service-account") {
		return CatSecret
	}
	// Bước 2: Schema DB và dữ liệu — migration, tệp schema/SQL, tệp cơ sở dữ liệu, xóa dữ liệu trong data/uploads/backups.
	if strings.Contains("/"+norm, "/migrations/") || strings.Contains("/"+norm, "/migration/") || strings.Contains("/"+norm, "/alembic/") ||
		base == "schema.prisma" || base == "schema.rb" || base == "structure.sql" || ext == ".sql" ||
		strings.HasPrefix(base, "schema.") && strings.Contains("/"+norm, "/db/") {
		return CatDBSchema
	}
	if ext == ".db" || ext == ".sqlite" || ext == ".sqlite3" || ext == ".mdb" {
		return CatDBSchema
	}
	if deleting && (strings.HasPrefix(norm, "data/") || strings.Contains(norm, "/data/") ||
		strings.HasPrefix(norm, "uploads/") || strings.Contains(norm, "/uploads/") || strings.HasPrefix(norm, "backups/")) {
		return CatDBSchema
	}
	// Bước 3: Thanh toán — đường dẫn chứa từ khóa thanh toán/nạp/rút tiền.
	for _, tok := range paymentTokens {
		if strings.Contains(norm, tok) {
			return CatPayment
		}
	}
	return CatNone
}

// Các mẫu lệnh shell nguy hiểm theo từng nhóm quyết định.
var (
	reDBCommand = regexp.MustCompile(`(?i)\b(drop\s+(table|database|schema|index|column|view)|alter\s+table|truncate\s+(table\s+)?[\w"` + "`" + `\[]|delete\s+from)\b|` +
		`\bprisma\s+(migrate|db\s+push)|\balembic\s+(upgrade|downgrade|revision)|manage\.py\s+(migrate|flush)|` +
		`\bknex\s+migrate|sequelize(-cli)?\s+db:|\brails\s+db:|\bflyway\b|\bliquibase\b|` +
		`wrangler\s+d1\s+(execute|migrations)|\bsupabase\s+db\b|\bdropdb\b|dropDatabase\(|redis-cli\b.*\bflush(all|db)\b`)
	reDataDelete = regexp.MustCompile(`(?i)(\brm\b|remove-item|\bdel\b|\berase\b|\brmdir\b|\brd\b)[^|;&]*` +
		`(\.db\b|\.sqlite3?\b|[\\/ ]data[\\/]|^data[\\/]|[\\/ ]uploads[\\/]|[\\/ ]backups?[\\/])`)
	reSecretCLI = regexp.MustCompile(`(?i)\b(wrangler|gh|vercel|netlify|fly|flyctl|heroku|supabase|doppler)\b[^|;&]*\b(secrets?|env\s+(add|rm|set|pull))\b|` +
		`aws\s+secretsmanager|kubectl\s+create\s+secret|gcloud\s+secrets|az\s+keyvault\s+secret`)
	reSecretWrite = regexp.MustCompile(`(?i)(>>?|set-content|add-content|out-file|tee|copy-item|cp|move-item|mv|remove-item|\brm\b)[^|;&]*` +
		`(\.env(\.[a-z0-9_-]+)?\b|\.pem\b|\.key\b|id_rsa|id_ed25519)`)
	rePaymentCLI = regexp.MustCompile(`(?i)\bstripe\s+(charges|refunds|payouts|customers|subscriptions|prices|products|payment_intents)\b|` +
		`api\.stripe\.com|api(-m)?\.paypal\.com|vnpayment\.vn|payment\.momo\.vn|zalopay\.vn`)
	reGovernance = regexp.MustCompile(`(?i)(^|[\s"'])--?(approve|approve-auto-push-main|allow-main|rekey-hmac|set-timeout|skip-seo|skip-comments|skip-security|skip-hygiene|sync-baseline|express)(=\S*)?([\s"']|$)|` +
		`\bsdlc\s+(approve|exception|impact)\b|human_approval|--seo[=\s]+off\b|--comments[=\s]+off\b|--mode[=\s]+personal\b`)
	// reHumanControl gồm lệnh duyệt quyết định/bật tự hành và việc khởi chạy mission (chặn agent tự sinh mission lồng nhau).
	// Ranh giới gồm cả dấu phẩy/ngoặc để bắt mảng đối số PowerShell (`status,--decide`) và danh sách Python (`['sen','--decide']`).
	reHumanControl  = regexp.MustCompile(`(?i)(^|[\s"',\[(])--?(decide|autonomy)(=[^\s,\])]*)?([\s"',\])]|$)|\bmission\s+(start|run)\b`)
	reSenInvocation = regexp.MustCompile(`(?i)(^|[\s/\\&;|("',\[])sen(\.exe|\.cmd|\.bat|\.ps1)?([\s"',\])]|$)|go\s+run\s+\S*cmd[/\\]sen`)
	// reConsoleLaunch nhận diện việc mở tiến trình trong console mới/ẩn/giả: đi kèm lời gọi sen thì là đường vòng qua cổng console nên chỉ người được chạy.
	reConsoleLaunch = regexp.MustCompile(`(?i)start-process|\bsaps\b|\bconhost(\.exe)?\b|\bwinpty(\.exe)?\b|\bopenconsole(\.exe)?\b|create_new_console|creationflags|detached_process|createpseudoconsole|node-pty|\bstart\s+(""\s+|/\w+\s+)*\S*\bsen\b`)
)

// ClassifyCommand phân loại một dòng lệnh shell (kể cả lệnh bọc powershell -c / sh -c vì so khớp trên toàn chuỗi).
func ClassifyCommand(cmdLine string) string {
	cmd := strings.TrimSpace(cmdLine)
	if cmd == "" {
		return CatNone
	}
	// Bước 1: Lệnh Sen điều khiển/tự phê duyệt — phân biệt lệnh dành riêng cho người với tự phê duyệt quản trị (so khớp cả bản đã gỡ nháy/backtick/caret).
	if reSenInvocation.MatchString(cmd) || reSenInvocation.MatchString(unescapeShell(cmd)) {
		cmd = unescapeShell(cmd)
		if reHumanControl.MatchString(cmd) || reConsoleLaunch.MatchString(cmd) {
			return CatHumanControl
		}
		if reGovernance.MatchString(cmd) {
			return CatGovernance
		}
	}
	// Bước 2: Thao tác schema DB/xóa dữ liệu, bí mật và thanh toán.
	switch {
	case reDBCommand.MatchString(cmd) || reDataDelete.MatchString(cmd):
		return CatDBSchema
	case reSecretCLI.MatchString(cmd) || reSecretWrite.MatchString(cmd):
		return CatSecret
	case rePaymentCLI.MatchString(cmd):
		return CatPayment
	}
	// Bước 3: Bất kỳ tham chiếu nào tới tệp bí mật (đọc, ghi qua python/node inline, copy...) đều thuộc nhóm bí mật.
	for _, tok := range reCmdPathSplit.Split(unescapeShell(cmd), -1) {
		if tok != "" && ClassifyPath(tok, false) == CatSecret {
			return CatSecret
		}
	}
	return CatNone
}

// reCmdPathSplit tách dòng lệnh thành các mảnh có thể là đường dẫn tệp.
var reCmdPathSplit = regexp.MustCompile(`[\s"'=(),;|&<>{}\[\]]+`)

// unescapeShell gỡ ký tự nháy và ký tự thoát PowerShell (`) / cmd.exe (^) dùng để ngụy trang tên lệnh/cờ.
func unescapeShell(s string) string {
	return strings.NewReplacer("`", "", "^", "", `"`, "", "'", "").Replace(s)
}

// CategoryLabelVI trả về nhãn tiếng Việt ngắn gọn của nhóm quyết định để hiển thị cho người dùng.
func CategoryLabelVI(cat string) string {
	switch cat {
	case CatDBSchema:
		return "Đổi schema DB / xóa dữ liệu"
	case CatSecret:
		return "Bí mật (secret/khóa/.env)"
	case CatPayment:
		return "Thanh toán"
	case CatGovernance:
		return "AI tự phê duyệt / tắt cổng kiểm định"
	case CatHumanControl:
		return "Lệnh điều khiển dành cho người"
	}
	return "Khác"
}
