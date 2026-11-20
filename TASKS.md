# TASKS LEDGER

| Task ID | Phase | Requirements | Components | Status | Exec State (§20) | Verdict (§20) | Scope Files |
|---|---|---|---|---|---|---|---|
| `T_HARDEN` | `P5` | R1 |  | `UNDONE` | `IMPLEMENTED` | `NOT_EXECUTED` | internal/storage/db.go, internal/storage/ssds_governance.go, internal/bridge/agy_cmd_guard.go, internal/bridge/agy_hooks.go, internal/bridge/companions.go, internal/workspace/snapshot.go, internal/workspace/integrity.go, internal/verify/parsers.go, cmd/sen/main.go |
| `T_FOUNDATION` | `P4` | REQ-NF-001 |  | `VERIFIED` | `VERIFIED` | `PASS` | README.md |
| `TASK-HARDEN-01` | `P5` | REQ-F-001, REQ-F-005 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/storage/db.go, internal/storage/ssds_governance.go |
| `TASK-HARDEN-02` | `P5` | REQ-F-002 |  | `VERIFIED` | `VERIFIED` | `PASS` | cmd/sen/main.go, internal/bridge/companions.go |
| `TASK-HARDEN-03` | `P5` | REQ-F-003 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/agy_cmd_guard.go, internal/bridge/agy_hooks.go |
| `TASK-HARDEN-04` | `P5` | REQ-F-004 |  | `UNDONE` | `TESTED` | `FAIL` | internal/workspace/snapshot.go |
| `TASK-HARDEN-05` | `P5` | REQ-F-006 |  | `OPEN` | `IMPLEMENTED` | `NOT_EXECUTED` | internal/ssds/blind_review.go, cmd/sen/commands_sdlc.go, cmd/sen/commands_sdlc_gov.go |
