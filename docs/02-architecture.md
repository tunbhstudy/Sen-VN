# Architecture Design: Sen-VN Security & Architecture Hardening

## 1. Architecture Overview
Kiến trúc `sen-mvp` giữ nguyên mô hình CLI đơn nhị phân viết bằng Go thuần túy (`cmd/sen`, `internal/storage`, `internal/bridge`, `internal/ssds`, `internal/workspace`, `internal/verify`) trên nền SQLite WAL. Đợt nâng cấp này gia cố 5 lớp cốt lõi: Sổ cái bất biến, Chữ ký HMAC, Tường lửa Shell, Streaming Snapshot, và Blind Review Broker.

## 2. System Boundaries & System Context
`sen.exe` giao tiếp với IDE (Antigravity / Claude Code) qua giao thức JSON stdin/stdout tại các điểm hook (`SessionStart`, `PreInvocation`, `PreToolUse`, `Stop`) và lưu trữ trạng thái tại `.sen/state.db`.

## 2.1 Technology Stack
- Ngôn ngữ: Go 1.26+ thuần túy (không CGO).
- Lưu trữ: SQLite WAL qua `modernc.org/sqlite`.
- Bảo mật: `crypto/hmac`, `crypto/sha256`, `crypto/rand`.

## 3. Components (Component Architecture)
- **COMP-STORAGE (`internal/storage/`):** Quản lý SQLite WAL, bổ sung index và đảm bảo `ssds_governance` hoạt động theo nguyên tắc append-only tuyệt đối (`REQ-F-001`, `REQ-F-005`).
- **COMP-CONFIG (`cmd/sen/main.go`, `internal/bridge/companions.go`):** Sinh khóa bí mật 256-bit tại `.sen/.secret_key` và ký/kiểm tra `config.json` bằng HMAC-SHA256 (`REQ-F-002`).
- **COMP-GUARD (`internal/bridge/agy_cmd_guard.go`, `agy_hooks.go`):** Phân tích cú pháp lệnh shell để chặn ghi mã nguồn ở P0..P3 và chặn các kỹ thuật nối chuỗi/mã hóa nhắm vào `.sen/` (`REQ-F-003`).
- **COMP-SNAPSHOT (`internal/workspace/snapshot.go`, `integrity.go`):** Tính SHA-256 luồng cho mọi kích thước tệp và sao lưu an toàn lên đến 100MB (`REQ-F-004`).
- **COMP-BLIND-REVIEW (`internal/ssds/`, `cmd/sen/commands_sdlc_gov.go`):** Cung cấp `review-pack` và `review-submit` cô lập ngữ cảnh và ép buộc khác mô hình (`REQ-F-006`).

## 4. Data Architecture
- Bổ sung chỉ mục (`CREATE INDEX IF NOT EXISTS`) trên `snapshots(task_id)`, `evidence(task_id)`, `ssds_governance(phase_id)`, `ssds_governance(record_kind)` (`REQ-F-005`).
- `ApproveGovernanceRecord` không `UPDATE` các bản ghi cũ mà `INSERT` một bản ghi `DECISION` mới trỏ tới `entry_hash` cuối cùng (`REQ-F-001`).

## 5. API Design
- Bổ sung lệnh con `sen sdlc review-pack --phase <P> --author-model <M>` và `sen sdlc review-submit --pack <ID> --reviewer-model <M> --verdict <PASS|FAIL>` (`REQ-F-006`).

## 6. Security Architecture
- Khóa bí mật HMAC-SHA256 lưu riêng tại `.sen/.secret_key` (quyền `0600`), tách biệt khỏi `config.json` (`REQ-F-002`).
- Bộ lọc `PreToolUse` cho `run_command` kiểm tra cả redirection (`>`, `>>`, `Set-Content`, `Out-File`, `tee`) trong các pha tiền thi hành P0..P3 (`REQ-F-003`).

## 7. Requirement Mapping
- `REQ-F-001` -> `COMP-STORAGE` (`internal/storage/ssds_governance.go`)
- `REQ-F-002` -> `COMP-CONFIG` (`cmd/sen/main.go`, `internal/bridge/companions.go`)
- `REQ-F-003` -> `COMP-GUARD` (`internal/bridge/agy_cmd_guard.go`, `agy_hooks.go`)
- `REQ-F-004` -> `COMP-SNAPSHOT` (`internal/workspace/snapshot.go`)
- `REQ-F-005` -> `COMP-STORAGE` (`internal/storage/db.go`)
- `REQ-F-006` -> `COMP-BLIND-REVIEW` (`internal/ssds/blind_review.go`, `cmd/sen/commands_sdlc_gov.go`)
- `REQ-NF-001`, `REQ-NF-002` -> Toàn bộ các component trên.

## 8. Non-functional Design
- Giữ nguyên cấu trúc Go thuần túy, không CGO (`REQ-NF-001`).
- Các hàm kiểm tra regex/token trong `PreToolUse` chạy thuần bộ nhớ trong < 5ms (`REQ-NF-002`).

## 9. Architecture Decisions
- Xem chi tiết tại `docs/adr/ADR-001-hardening.md`.
