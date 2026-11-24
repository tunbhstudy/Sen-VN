# 🚀 Kho Lưu Trữ Quy Chuẩn Git Push Trust-Once & Auto-Fix CI (`SEN-STD-CI-001`)

Tiêu chuẩn tự động hóa giai đoạn bàn giao mã nguồn và vòng sửa lỗi CI có kiểm soát trong lệnh `sen done --push [--watch-ci]`.

| Phiên bản | Văn Bản Nhúng Chính Thức | Ngày Cập Nhật | Chữ Ký SHA-256 | Trạng Thái |
|:---:|:---|:---:|:---:|:---:|
| **v1.0.0** | [`internal/standards/ci/versions/v1.0.0/standard.md`](../../../internal/standards/ci/versions/v1.0.0/standard.md) | 2026-11-24 | `F3A83466F85B9245D16C3336F5175F795A169A4BFA89F7ECD6C59C0CDE3018B4` | **Đã Tích Hợp (Active)** |

## Cơ Chế Trọng Tâm
- **Trust-Once Per-Project cho `main`/`master` (`CI-GIT-02`):** Duyệt 1 lần duy nhất qua `sen status --approve-auto-push-main` hoặc `sen done --push --allow-main` (`force_ask`). Sen ghim URL `origin` + nhánh vào `.sen/config.json` ký `.sen/config.hmac` cấp OS; mọi lần push sau tự động chạy không hỏi lại. Tự khóa lại nếu đổi remote, dùng `--force`, hoặc ở bậc `WF_CRITICAL`.
- **Stage Có Phạm Vi (`CI-GIT-01`):** Chỉ stage `scope_files` đã `VERIFIED` + state docs phù hợp quy trình, cấm `git add -A` và chặn `.env`, `*.pem`, `*.key`.
- **Auto-Fix CI Giới Hạn 3 Vòng (`CI-WATCH-01`):** Gọi trực tiếp `gh run list`/`watch`/`view --log-failed` (ẩn toàn bộ secret bằng `redact.ScrubText`), khóa `[CI QUARANTINE 3/3]` ở lần fail thứ 3 và giữ `WF_FAST` ở `P5` cho tới khi CI xanh.
- **Cổng Vệ Sinh Kho Mã (`CI-CLEAN-01`):** `sen init` tự gia cố `.gitignore` trên kho Git; `sen done --push` chặn fail-closed nếu phát hiện tệp rác nội bộ Sen/AI (`.sen/`, `.agents/`, `.claude/`, tệp trạng thái cá nhân ở `WF_FAST`) hoặc rác cache/bytecode (`__pycache__/`, `*.pyc`, `.pytest_cache/`, `node_modules/`, `.next/`); `sen status --clean-repo` (`force_ask`) gỡ sạch khỏi chỉ mục Git bằng `git rm --cached` mà không xóa mã nguồn.
