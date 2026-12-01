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
| `TASK-V15-PANORAMIC` | `P5` | R3 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/agy_lang.go, internal/bridge/agy_hooks.go, internal/bridge/agy_ssds_activation.go, internal/bridge/templates.go, rules/AGENTS.md, AGENTS.md |
| `TASK-V15-SECAUDIT` | `P5` | R3, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/security/audit_gate.go, cmd/sen/commands_sdlc_gov.go, cmd/sen/commands_exec.go, internal/verify/done_gate.go, internal/bridge/sdlc_closure.go, internal/bridge/agy_cmd_guard.go, internal/bridge/agy_hooks.go |
| `TASK-V15-RELEASE` | `P5` | R3, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/workspace/domain.go, plugin.json, CHANGELOG.md, v15_panoramic_security_audit_test.go |
| `TASK-V15-TESTSYNC` | `P5` | R3, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | e2e_plugin_wrapper_test.go, e2e_v11_test.go, internal/bridge/bridge_packages_test.go, internal/bridge/bridge_test.go, v14_dual_mode_standards_ci_test.go, v14_narration_hygiene_test.go |
| `TASK-V15-SECFIX` | `P5` | R3, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/security/audit_gate.go, internal/bridge/agy_cmd_guard.go, internal/bridge/agy_hooks.go, v15_security_audit_hardening_test.go |
| `TASK-V151-VERBANNER` | `P5` | R4, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | cmd/sen/main.go, internal/bridge/agy_lang.go, internal/bridge/templates.go, internal/workspace/domain.go, rules/AGENTS.md, AGENTS.md, plugin.json, CHANGELOG.md, v15_version_banner_test.go |
| `TASK-V151-TESTSYNC` | `P5` | R4 |  | `VERIFIED` | `VERIFIED` | `PASS` | e2e_plugin_wrapper_test.go, e2e_v11_test.go, internal/bridge/bridge_packages_test.go, internal/bridge/bridge_test.go |
| `TASK-V160-AUTONOMY` | `P5` | R5, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/agy_media_guard.go, internal/workspace/snapshot.go, internal/workspace/domain.go, internal/bridge/templates.go, rules/AGENTS.md, AGENTS.md, plugin.json, CHANGELOG.md, v16_frictionless_autonomy_test.go |
| `TASK-V160-TESTSYNC` | `P5` | R5 |  | `VERIFIED` | `VERIFIED` | `PASS` | e2e_plugin_wrapper_test.go, e2e_v11_test.go, internal/bridge/bridge_packages_test.go, internal/bridge/bridge_test.go |
| `TASK-V160-SECFIX` | `P5` | R5, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/bridge/agy_media_guard.go, internal/bridge/agy_cmd_guard.go, internal/workspace/risk.go, internal/workspace/integrity.go, v16_frictionless_autonomy_test.go |
| `TASK-V170-WEBGUARD-WATCHDOG` | `P5` | R6, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/security/web_guard.go, internal/verify/runner.go, internal/verify/done_gate.go, internal/bridge/agy_lang.go, internal/bridge/templates.go, internal/workspace/domain.go, rules/AGENTS.md, AGENTS.md, plugin.json, CHANGELOG.md, v17_webguard_watchdog_test.go |
| `TASK-V170-TESTSYNC` | `P5` | R6 |  | `VERIFIED` | `VERIFIED` | `PASS` | e2e_plugin_wrapper_test.go, e2e_v11_test.go, internal/bridge/bridge_packages_test.go, internal/bridge/bridge_test.go, v14_dual_mode_standards_ci_test.go |
| `TASK-V171-DOCSYNC` | `P5` | R7 |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/docsync/checker.go, internal/standards/docsync/checker_test.go, internal/verify/done_gate.go, internal/verify/runner.go, CHANGELOG.md, README.md, README.vi.md |
| `TASK-V172-WEBGUARD-V2` | `P5` | R8, R_sec |  | `VERIFIED` | `VERIFIED` | `PASS` | internal/standards/security/web_guard.go, internal/bridge/templates.go, rules/AGENTS.md, AGENTS.md, v17_webguard_watchdog_test.go, v14_dual_mode_standards_ci_test.go, CHANGELOG.md |
