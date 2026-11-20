# Requirements Specification: Sen-VN Security & Architecture Hardening

## 1. Project Overview
Tài liệu đặc tả các yêu cầu chức năng và phi chức năng nhằm khắc phục toàn diện các lỗ hổng bảo mật, điểm hình thức và khiếm khuyết kiến trúc của `sen-mvp` (Sen-VN v1.2.0 / SSDS v1.0.0).

## 2. Business Objectives
- Đảm bảo tính bất biến thực sự của sổ cái quản trị (`ssds_governance`).
- Ngăn chặn các hành vi qua mặt tường lửa ghi mã qua shell (`run_command`) và giả mạo kết quả kiểm thử.
- Chuẩn hóa cơ chế phản biện mù (`Blind Review`) và tách biệt mô hình (`Cross-Model`).

## 3. Stakeholders
- Chủ dự án / Kỹ sư trưởng (Anh Tun).
- Người dùng cuối (Lập trình viên sử dụng AI coding agents).

## 4. User Personas
- **Tech Lead / Reviewer:** Cần bằng chứng kiểm thử và phê duyệt trung thực, không bị AI tự diễn kịch.
- **AI Coding Agent:** Bị kiểm soát chặt chẽ phạm vi ghi tệp, không thể tự phê duyệt hoặc sửa sổ cái.

## 5. Scope
- Sổ cái SQLite (`internal/storage/`).
- Cơ chế ký cấu hình (`cmd/sen/main.go`, `internal/bridge/companions.go`).
- Bộ lọc lệnh shell (`internal/bridge/agy_cmd_guard.go`, `agy_hooks.go`).
- Snapshot & khôi phục tệp lớn (`internal/workspace/snapshot.go`, `integrity.go`).
- Giao thức Blind Review (`review-pack` / `review-submit`).

## 6. Out of Scope
- Thay đổi giao diện IDE bên ngoài `sen-mvp`.
- Viết lại toàn bộ bằng ngôn ngữ khác ngoài Go.

## 7. Functional Requirements
- **REQ-F-001**: Strict Append-Only Governance Ledger — `ApproveGovernanceRecord` phải ghi thêm bản ghi `DECISION` mới nối tiếp `entry_hash` thay vì `UPDATE` lịch sử.
- **REQ-F-002**: HMAC-SHA256 Config Signing — Thay thế `.sen/config.sha256` thuần bằng chữ ký HMAC-SHA256 sử dụng khóa bí mật cục bộ.
- **REQ-F-003**: Shell Write & Obfuscation Guard — Chặn các lệnh shell ghi tệp mã nguồn ở pha P0..P3 và chặn các kỹ thuật nối chuỗi/mã hóa nhắm vào `.sen/`.
- **REQ-F-004**: Streaming Hash & Large File Backup — Tính SHA-256 luồng cho mọi kích thước tệp và nâng ngưỡng sao lưu an toàn lên 100MB.
- **REQ-F-005**: Database Indexes — Bổ sung các index cần thiết cho `snapshots`, `evidence`, `ssds_governance`.
- **REQ-F-006**: Blind Review Protocol — Tách quy trình phản biện thành `review-pack` (đóng gói mù) và `review-submit` (kiểm tra khác model và không chứa prompt mớm cung).

## 8. Non-functional Requirements
- **REQ-NF-001**: Tương thích ngược 100% với toàn bộ test suite hiện tại (`go test ./...`).
- **REQ-NF-002**: Độ trễ xử lý hook `PreToolUse` dưới 50ms trên Windows.

## 9. User Stories
- As a Tech Lead, I want `sen` to enforce append-only governance and HMAC-signed configs, so that no AI agent can tamper with approval history or configuration files.

## 10. Business Rules
- REQ-BR-001: Mọi thay đổi trên `ssds_governance` chỉ được phép nối thêm (append-only).

## 11. Acceptance Criteria
- Given một bản ghi `CHANGE_IMPACT` hoặc `REVIEW` đã tồn tại trong `ssds_governance`, when gọi `ApproveGovernanceRecord`, then bản ghi cũ giữ nguyên `entry_hash` và một bản ghi `DECISION` mới được nối vào đuôi chuỗi.
- Given một lệnh `run_command` chứa `Set-Content` hoặc `> main.go` ở pha P0..P3, when `PreToolUse` kiểm tra, then hook trả về `deny`.

## 12. Constraints
- Thuần Go, không CGO, không phụ thuộc thư viện ngoài mới.

## 13. Assumptions
- Người dùng có quyền ghi vào thư mục `.sen/` khi khởi tạo khóa HMAC.

## 14. Risks
- Các bài test cũ kiểm tra `ApproveGovernanceRecord` cập nhật trực tiếp cột `approved` cần được điều chỉnh hoặc hỗ trợ tương thích hợp lý.

## 15. Open Questions
- Không có câu hỏi mở nào chặn quá trình thiết kế.

## 16. Requirement Traceability
- Toàn bộ `REQ-F-001`..`REQ-F-006` và `REQ-NF-001`..`REQ-NF-002` sẽ được ánh xạ vào `docs/02-architecture.md` và `docs/traceability-matrix.md`.

