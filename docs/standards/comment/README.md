# 💬 Kho Lưu Trữ Quy Chuẩn Comment Chi Tiết (`SEN-STD-CODE-001`)

Tiêu chuẩn bắt buộc tài liệu hóa mã nguồn theo chế độ **diff-aware** (chỉ kiểm tra tệp/hàm tạo mới hoặc chỉnh sửa trong phạm vi task, không phạt oan mã cũ) cho dự án `code` và `web`.

| Phiên bản | Văn Bản Nhúng Chính Thức | Ngày Cập Nhật | Chữ Ký SHA-256 | Trạng Thái |
|:---:|:---|:---:|:---:|:---:|
| **v1.0.0** | [`internal/standards/comment/versions/v1.0.0/standard.md`](../../../internal/standards/comment/versions/v1.0.0/standard.md) | 2026-11-24 | `B951A0CBC1476C607E7CA2D874F0E627A7B3DC8F3D128019FA28D5E0B62360F0` | **Đã Tích Hợp (Active)** |

## 5 Điều Khoản Bắt Buộc (`REQUIRED`)
- **`CMT-FILE-01`:** Header đầu tệp `>= 15` ký tự không trắng (sau `//go:build`, shebang, `'use client'`).
- **`CMT-FUNC-01`:** Doc-comment liền kề phía trên mọi hàm/method/class/component mới hoặc sửa (`>= 3` dòng thân).
- **`CMT-SYNC-01`:** Sửa chữ ký hàm bắt buộc phải cập nhật doc-comment tương ứng.
- **`CMT-BLOCK-01`:** Hàm non-test `> 25` dòng hoặc phức tạp cao (lồng `>= 3` tầng / regex / SQL / crypto) bắt buộc có `>= 1` section comment có nghĩa cho mỗi 25 dòng.
- **`CMT-NOISE-01`:** Chặn comment `< 12` ký tự alphanumeric UTF-8, placeholder (`TODO`/`FIXME`/`fix`) hoặc lặp lại y nguyên tên hàm.
