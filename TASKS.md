# TASKS LEDGER

| Task ID | Phase | Requirements | Components | Status | Exec State (§20) | Verdict (§20) | Scope Files |
|---|---|---|---|---|---|---|---|
| `TASK-SEC-STD` | `P5` | R1, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/security/checker.go, internal/standards/security/checker_test.go, internal/ssds/validator_phases.go |
| `TASK-SDLC-CLOSURE` | `P5` | R1, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/sdlc_closure.go, internal/bridge/companions.go, internal/bridge/agy_hooks.go, internal/bridge/agy_cmd_guard.go |
| `TASK-VERIFY-WIRE` | `P5` | R1, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/verify/runner.go, internal/verify/done_gate.go, internal/bridge/templates.go, AGENTS.md, rules/AGENTS.md |
| `TASK-CLI-E2E` | `P5` | R1, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | cmd/sen/commands_begin.go, cmd/sen/commands_exec.go, cmd/sen/commands_sdlc.go, cmd/sen/main.go, v14_proactive_security_hardening_test.go |
| `TASK-WS-LAYOUT` | `P5` | R2 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/workspace/config.go, internal/workspace/isolation.go, internal/workspace/layout.go, internal/bridge/companions.go, internal/bridge/agy_cmd_guard.go |
| `TASK-UPSTREAM-SYNC` | `P5` | R2 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/upstream_sync.go, internal/bridge/updater.go, internal/bridge/agy_hooks.go, cmd/sen/commands.go, cmd/sen/main.go |
| `TASK-WS-E2E` | `P5` | R2 |  | `VERIFIED` | `VERIFIED` | `PASS` | scripts/install-sen.ps1, v14_workspace_upstream_test.go |
| `TASK-FIX-WIN-UNC` | `P5` | R2 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/workspace/config.go |
