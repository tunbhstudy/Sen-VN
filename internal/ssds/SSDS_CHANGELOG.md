# SEN SOFTWARE DEVELOPMENT STANDARD — CHANGELOG (`SEN-STD-SDLC-001`)

Tài liệu này theo dõi toàn bộ lịch sử phiên bản của **SEN SOFTWARE DEVELOPMENT STANDARD (`SEN-STD-SDLC-001`)**, được quản trị độc lập với vòng đời phát hành của binary `Sen-VN`.

## Quy tắc phân loại nâng cấp chuẩn SSDS
- **`PATCH` (`1.0.x`)**: Tinh chỉnh diễn đạt, sửa lỗi parser Markdown mà không làm thay đổi cấu trúc pha, deliverables hay điều kiện cổng chất lượng.
- **`MINOR` (`1.x.0`)**: Bổ sung hướng dẫn chuyên ngành hoặc kiểm tra khuyến nghị tương thích ngược (dự án cũ không bị đứt gãy).
- **`MAJOR` (`x.0.0`)**: Thay đổi chuỗi pha, thêm mục bắt buộc mới trong tài liệu hoặc siết chặt cổng phê duyệt (yêu cầu chạy `sen sdlc version --check` và phê duyệt `CRITICAL` trước khi nâng cấp).

---

## `[1.1.0]` — 2026-11-24 (`MINOR — DUAL-MODE & LINKED STANDARDS`)
- **Dual-Mode tự động (`WF_FAST` — Nhanh–Chắc–Chuẩn):** Bổ sung bậc quy trình `WF_FAST` (`P5 -> P6`) bên cạnh `WF_MICRO | WF_STANDARD | WF_CRITICAL`. Cho phép phát triển cá nhân/solo vào thẳng pha code (`P5`) mà không bị khóa bởi bộ tài liệu hành chính `P0..P3`, nhưng giữ nguyên 100% tường lửa phạm vi tệp, khóa test cũ, kiểm chứng binary thật (`tests_ran > 0`), Quarantine `<= 3` và `sen undo`. Tự động nâng lên `WF_STANDARD`/`WF_CRITICAL` với repo nhóm/doanh nghiệp hoặc miền rủi ro cao.
- **Chuẩn liên kết (`§15.1–§15.3`):** Kết nối trực tiếp 3 tiêu chuẩn chuyên ngành quản trị phiên bản độc lập: `SEN-STD-SEO-001` (SEO Web), `SEN-STD-CODE-001` (Comment chi tiết diff-aware), và `SEN-STD-CI-001` (Trust-Once Auto-Push Git & Auto-Fix CI `<= 3` vòng).
- **Tương thích ngược tuyệt đối:** Gói `v1.0.0` giữ nguyên bất biến; mọi dự án cũ đang ghim `v1.0.0` không bị ảnh hưởng cho tới khi người dùng chủ động chạy `sen sdlc version --upgrade 1.1.0`.

## `[1.0.0]` — 2026-11-11 (`INITIAL BASELINE`)
- **Phạm vi:** 7 Phần, 28 Điều khoản chính thức của `SEN-STD-SDLC-001 v1.0.0`.
- **Tự động kích hoạt (§1–§3):** Bao phủ 15 loại hình yêu cầu phần mềm, phân loại 7 nhóm dự án (`GREENFIELD..RESEARCH`), chấm điểm 8 chiều rủi ro và tuyển chọn 3 khung `WF_MICRO | WF_STANDARD | WF_CRITICAL`.
- **Phân tách vai trò & Phản biện độc lập (§4, §18):** 27 vai trò chuyên môn thuộc 6 khối; tách bạch trung thực `SELF_REVIEW` với `INDEPENDENT_AI_REVIEW`, `AUTOMATED_VALIDATION` và `HUMAN_APPROVAL`.
- **Máy trạng thái 10 Pha SDLC (§5–§14, §22):** `P0` Charter (8 mục) → `P1` Requirements (16 mục, `REQ-F/NF/BR/CON`, User Story, `Given/When/Then`) → `P2` Architecture & `ADR-*` → `P3` Planning (10 thuộc tính task) → `P4` Foundation → `P5` Implementation → `P6` QA & Security (chống báo láo `PASS`) → `P7` Release → `P8` Handover → `P9` Maintenance.
- **Kiểm soát chất lượng & Quản trị (§16–§27):** Truy vết 6 mắt xích (`docs/traceability-matrix.md`), khóa băm Change Impact Analysis (`CIA-*`), 4 trạng thái thực thi (`IMPLEMENTED..VERIFIED`), 3 cấp thẩm quyền (`MINOR/MAJOR/CRITICAL`), hồ sơ ngoại lệ có thời hạn (`EXC-*`) và báo cáo tiến độ chuẩn 8 phần (§25).

