# Traceability Matrix (SSDS §16)

| Requirement | Component | Task ID | Source File | Test Case | Release |
| :--- | :--- | :--- | :--- | :--- | :--- |
| REQ-F-001 | COMP-STORAGE | TASK-HARDEN-01 | `internal/storage/ssds_governance.go` | `TestSSDSGovernanceChain` | v1.2.1 |
| REQ-F-002 | COMP-CONFIG | TASK-HARDEN-02 | `cmd/sen/main.go` | `TestHardeningP0` | v1.2.1 |
| REQ-F-003 | COMP-GUARD | TASK-HARDEN-03 | `internal/bridge/agy_cmd_guard.go` | `TestHardeningP0` | v1.2.1 |
| REQ-F-004 | COMP-SNAPSHOT | TASK-HARDEN-04 | `internal/workspace/snapshot.go` | `TestSnapshotLargeFile` | v1.2.1 |
| REQ-F-005 | COMP-STORAGE | TASK-HARDEN-01 | `internal/storage/db.go` | `TestStoreIndexes` | v1.2.1 |
| REQ-F-006 | COMP-BLIND-REVIEW | TASK-HARDEN-05 | `internal/ssds/blind_review.go` | `TestBlindReview` | v1.2.1 |
| REQ-NF-001 | COMP-STORAGE | TASK-HARDEN-05 | `cmd/sen/main.go` | `go test ./...` | v1.2.1 |
| REQ-NF-002 | COMP-GUARD | TASK-HARDEN-03 | `internal/bridge/agy_hooks.go` | `TestPreToolUseLatency` | v1.2.1 |
