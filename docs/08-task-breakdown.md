# Task Breakdown: Sen-VN Security & Architecture Hardening

## Milestones
- M1: Cứng hóa sổ cái & lưu trữ (`TASK-HARDEN-01`, `TASK-HARDEN-04`)
- M2: Cứng hóa tường lửa, HMAC & Blind Review (`TASK-HARDEN-02`, `TASK-HARDEN-03`, `TASK-HARDEN-05`)

## Tasks
### TASK-HARDEN-01: Database Indexes & Append-Only Governance
- **Requirement:** REQ-F-001, REQ-F-005
- **Component:** COMP-STORAGE
- **Dependencies:** None
- **Output:** `internal/storage/db.go`, `internal/storage/ssds_governance.go`
- **Acceptance Criteria:** `ApproveGovernanceRecord` chỉ ghi nối thêm (`DECISION`), không `UPDATE` hash cũ; bổ sung indexes cho `snapshots`, `evidence`, `ssds_governance`.
- **Test:** `go test ./internal/storage/...`
- **Complexity:** Medium
- **Status:** PENDING

### TASK-HARDEN-02: HMAC-SHA256 Config Signing
- **Requirement:** REQ-F-002
- **Component:** COMP-CONFIG
- **Dependencies:** TASK-HARDEN-01
- **Output:** `cmd/sen/main.go`, `internal/bridge/companions.go`
- **Acceptance Criteria:** `.sen/config.json` được ký và kiểm tra bằng HMAC-SHA256 với khóa `.sen/.secret_key`.
- **Test:** `go test ./internal/bridge/...`
- **Complexity:** Medium
- **Status:** PENDING

### TASK-HARDEN-03: Shell Write & Obfuscation Guard
- **Requirement:** REQ-F-003
- **Component:** COMP-GUARD
- **Dependencies:** None
- **Output:** `internal/bridge/agy_cmd_guard.go`, `internal/bridge/agy_hooks.go`
- **Acceptance Criteria:** Chặn `run_command` ghi tệp mã nguồn ở pha P0..P3 và chặn kỹ thuật nối chuỗi `.sen`.
- **Test:** `go test -run TestHardeningP0 .`
- **Complexity:** High
- **Status:** PENDING

### TASK-HARDEN-04: Streaming Hash & Large File Backup
- **Requirement:** REQ-F-004
- **Component:** COMP-SNAPSHOT
- **Dependencies:** None
- **Output:** `internal/workspace/snapshot.go`, `internal/workspace/integrity.go`
- **Acceptance Criteria:** Tính SHA-256 luồng cho mọi kích thước tệp, nâng ngưỡng sao lưu lên 100MB.
- **Test:** `go test ./internal/workspace/...`
- **Complexity:** Medium
- **Status:** PENDING

### TASK-HARDEN-05: Blind Review Protocol (review-pack / review-submit)
- **Requirement:** REQ-F-006, REQ-NF-001, REQ-NF-002
- **Component:** COMP-BLIND-REVIEW
- **Dependencies:** TASK-HARDEN-01
- **Output:** `internal/ssds/blind_review.go`, `cmd/sen/commands_sdlc_gov.go`
- **Acceptance Criteria:** Tách đôi `review-pack` và `review-submit`, kiểm tra `author_model != reviewer_model` và chống mớm cung.
- **Test:** `go test ./internal/ssds/...`
- **Complexity:** High
- **Status:** PENDING
