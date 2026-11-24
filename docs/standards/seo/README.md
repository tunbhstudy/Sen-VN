# 🔍 Kho Lưu Trữ Quy Chuẩn SEO Web (`SEN-STD-SEO-001`)

Tiêu chuẩn thiết kế và kiểm định SEO tĩnh xác định cho mọi dự án Web (`DomainProfile == "web"` hoặc `--seo on`) trong hệ sinh thái **Sen-VN**.

| Phiên bản | Văn Bản Nhúng Chính Thức | Ngày Cập Nhật | Chữ Ký SHA-256 | Trạng Thái |
|:---:|:---|:---:|:---:|:---:|
| **v1.0.0** | [`internal/standards/seo/versions/v1.0.0/standard.md`](../../../internal/standards/seo/versions/v1.0.0/standard.md) | 2026-11-24 | `089716B855FA3BF87F0EA89495430812E2A537A3701731F0CC7E70B7F514D74E` | **Đã Tích Hợp (Active)** |

## Phạm Vi Kiểm Định Tự Động (`12 REQUIRED` + `5 RECOMMENDED`)
1. **Technical (`SEO-TECH-01..04`):** `robots.txt`/`robots.ts`, `sitemap.xml`/`sitemap.ts`, `canonical`/`metadataBase`, custom `404`/`not-found` + web manifest.
2. **Metadata & Social (`SEO-META-01..05`):** `<html lang>`, `title` không placeholder (`10–70` ký tự), `description` (`50–170` ký tự), OpenGraph + Twitter Card, `viewport`.
3. **Semantic HTML (`SEO-SEM-01..04`):** tối đa 1 `<h1>` mỗi page, `>= 1` `<h1>` trang chủ, 100% `<img>`/`<Image>` có `alt` (hoặc `aria-hidden="true"`), landmarks & thứ tự heading.
4. **Structured Data (`SEO-SCHEMA-01`):** `application/ld+json` hợp lệ cú pháp với `@context: schema.org` và `@type`.
5. **Performance & CWV (`SEO-PERF-01..03`):** kích thước ảnh / `next/image`, `async`/`defer` script ngoài, `next/font` hoặc `font-display: swap`.
