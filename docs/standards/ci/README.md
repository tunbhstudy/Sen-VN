# 🚀 Kho Lưu Trữ Quy Chuẩn Git Push Trust-Once & Auto-Fix CI (`SEN-STD-CI-001`)

Tiêu chuẩn tự động hóa giai đoạn bàn giao mã nguồn và vòng sửa lỗi CI có kiểm soát trong lệnh `sen done --push [--watch-ci]`.

| Phiên bản | Văn Bản Nhúng Chính Thức | Ngày Cập Nhật | Chữ Ký SHA-256 | Trạng Thái |
|:---:|:---|:---:|:---:|:---:|
| **v1.0.0** | [`internal/standards/ci/versions/v1.0.0/standard.md`](../../../internal/standards/ci/versions/v1.0.0/standard.md) | 2026-11-24 | `861FAA5630899F39153295AEABB96C698053C8CEB247AB775D8FE9337E9A62AB` | **Đã Tích Hợp (Active)** |

## Cơ Chế Trọng Tâm
- **Trust-Once Per-Project cho `main`/`master` (`CI-GIT-02`):** Duyệt 1 lần duy nhất qua `sen status --approve-auto-push-main` hoặc `sen done --push --allow-main` (`force_ask`). Sen ghim URL `origin` + nhánh vào `.sen/config.json` ký `.sen/config.hmac` cấp OS; mọi lần push sau tự động chạy không hỏi lại. Tự khóa lại nếu đổi remote, dùng `--force`, hoặc ở bậc `WF_CRITICAL`.
- **Stage Có Phạm Vi (`CI-GIT-01`):** Chỉ stage `scope_files` đã `VERIFIED` + state docs, cấm `git add -A` và chặn `.env`, `*.pem`, `*.key`.
- **Auto-Fix CI Giới Hạn 3 Vòng (`CI-WATCH-01`):** Gọi trực tiếp `gh run list`/`watch`/`view --log-failed` (ẩn toàn bộ secret bằng `redact.ScrubText`), khóa `[CI QUARANTINE 3/3]` ở lần fail thứ 3 và giữ `WF_FAST` ở `P5` cho tới khi CI xanh.
