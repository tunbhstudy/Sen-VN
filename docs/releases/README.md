# Sen-VN Releases Index

Danh mục toàn bộ các bản phát hành chính thức của **Sen-VN**:

| Phiên bản | Ngày phát hành | Điểm nhấn chính | Chi tiết Tiếng Việt | English Details |
|:---:|:---:|---|:---:|:---:|
| **v1.9.0** | 2026-12-19 | **Sao lưu hội thoại 4h (`sen archive` + Google Drive `rclone`), `sen doctor`, `sen uninstall`, `sen mcp`, `web-internal` + `--web-guard`, GitLab CI (`glab`), `fetch()` SSRF, Rust/C#/Java/Dart & 4 bản vá bảo mật.** | [🇻🇳 **Bản Tiếng Việt**](v1.9.0.md) | [📋 **CHANGELOG**](../../CHANGELOG.md#190---2026-12-19) |
| **v1.8.1** | 2026-12-15 | **Bản vá bảo mật**: lệnh chỉ dành cho người yêu cầu gõ lại mã xác nhận trên console hiển thị (chặn agent mở console ẩn), `--rekey-hmac` luôn cần terminal, bộ test không còn tạo khóa rác. | [🇻🇳 **Bản Tiếng Việt**](v1.8.1.md) | [📋 **CHANGELOG**](../../CHANGELOG.md#181---2026-12-15) |
| **v1.8.0** | 2026-12-15 | **Đa harness Antigravity / Claude Code / Codex, chế độ tự hành & `sen mission`**: hàng chờ quyết định ký HMAC (chỉ chờ người với schema DB/xóa dữ liệu, secret, thanh toán), giao việc headless khi vắng mặt, `sen status --set-timeout`, 7 vòng gia cố bảo mật độc lập. | [🇻🇳 **Bản Tiếng Việt**](v1.8.0.md) | [📋 **CHANGELOG**](../../CHANGELOG.md#180---2026-12-15) |
| **v1.5.0 – v1.7.1** | 2026-11-27 – 2026-11-30 | Đọc toàn cảnh đa mục (Mode A) & cổng `security-audit` bắt buộc trước push (v1.5.0), nhãn phiên bản `[Sen-VN v…]` (v1.5.1), giảm popup Accept (v1.6.0), `SEC-WEB-GUARD-01` & watchdog 10 phút (v1.7.0), cổng đồng bộ tài liệu `SEN-STD-DOC-001` (v1.7.1). | [📋 **CHANGELOG**](../../CHANGELOG.md) | [📋 **CHANGELOG**](../../CHANGELOG.md) |
| **v1.4.0** | 2026-11-24 | **Dual-Mode tự động (`SSDS v1.1.0` + `WF_FAST`) & 3 Bộ Tiêu Chuẩn Nhúng**: `SEN-STD-SEO-001` (SEO Web), `SEN-STD-CODE-001` (Comment chi tiết diff-aware), `SEN-STD-CI-001` (Trust-Once `main`/`master` auto-push & Auto-Fix CI `<= 3` vòng), `--rekey-hmac` an toàn và sửa lỗi chặn thư mục artifact Antigravity. | [🇻🇳 **Bản Tiếng Việt**](v1.4.0.md) | [🇻🇳 **Release Notes**](v1.4.0.md) |
| **v1.2.0** | 2026-11-11 | **Tích hợp toàn diện Chuẩn Kỹ thuật Phần mềm SEN (SSDS v1.0.0 / SEN-STD-SDLC-001)**: 9 lệnh CLI, 8 bảng SQLite WAL, 27 vai trò kỹ sư, tường lửa ghi mã P0..P3, cô lập đa dự án, độc lập phiên bản tiêu chuẩn Part II. | [🇻🇳 **Bản Tiếng Việt**](v1.2.0.md) | [🇬🇧 **English Note**](v1.2.0.en.md) |
| **v1.1.0** | 2026-11-11 | Phân loại rủi ro 3 bậc (`SMALL`/`MEDIUM`/`LARGE`), chế độ tự hành `--express`, giới hạn sửa lỗi `<= 3` vòng (`[QUARANTINE 3/3]`), phản biện biện chứng (`sen-dialectical`), đóng gói kỹ năng (`sen-skill-capture`), khóa media thô và kiểm chứng `ffprobe`. | [🇻🇳 **Bản Tiếng Việt**](v1.1.0.md) | [🇬🇧 **English Note**](v1.1.0.md) |
| **v1.0.0** | 2026-11-11 | Bản phát hành khởi nguyên: 8 lệnh Go CLI, sổ cái 5 bảng SQLite WAL, quản lý baseline và undo không phụ thuộc Git, kiểm chứng subprocess trực tiếp, cổng `sen done` đạt 100% yêu cầu. | [🇻🇳 **Bản Tiếng Việt**](v1.0.0.md) | [🇬🇧 **English Note**](v1.0.0.md) |

