# Sen-VN v1.8.1 + SSDS v1.1.0 — Project Context (`docs/CONTEXT.md`)

## Overview
- **Module:** `github.com/developerfs0110/Sen-VN` (`go 1.26.0` minimum, zero CGO; direct dependencies: `modernc.org/sqlite`, `golang.org/x/sys`).
- **Version:** `1.8.1` + `[Unreleased]` hardening (`plugin.json`, `workspace.CurrentVersion`, `packages.lock.json`) bundling **`SEN-STD-SDLC-001` (`SSDS v1.1.0` Dual-Mode `WF_FAST` + `P0..P9`, `workspace.DefaultSSDSVersion`)**.
- **Primary Repo & Mirror:** GitLab (`gitlab.com/developer.fs.0110/Sen-VN`, primary + GitLab CI) · GitHub (`github.com/tunbhstudy/Sen-VN`, read-only mirror).
- **Distribution:** Single Go binary (`sen` / `sen.exe`) + Native Antigravity Plugin (`plugin.json`, `hooks.json` under `"sen-vn"`, `rules/AGENTS.md`, `skills/{sen-setup,sen-dialectical,sen-skill-capture}/`) + Multi-Harness Hook Wiring (`sen init --harness all|claude|codex|agy|none`) + Zero-Build Wrappers (`bin/sen.cmd`, `bin/sen`) + Installers (`scripts/install-sen.ps1`, `scripts/install-sen.sh`, `setup.cmd`, `setup.sh`).
- **Database & CLI:** `.sen/state.db` (`modernc.org/sqlite`, WAL mode, 8 canonical tables: `evidence`, `requirements`, `rules`, `snapshots`, `ssds_governance`, `ssds_phases`, `ssds_project`, `tasks`) + 9 core CLI commands (`init`, `brief`, `intake`, `begin`, `verify`, `undo`, `done`, `status`, `sdlc`) + `mission` orchestrator.

## Locked Architectural Decisions (`v1.8.1+` / `SSDS v1.1.0`)
1. **Dual-Mode SSDS & Zero-Prompt Activation:** `PreInvocation` / `UserPromptSubmit` (`internal/bridge/agy_ssds_activation.go`) detects bilingual software intent, runs Brownfield audits (§2.3), and bootstraps `WF_FAST` (`P5 -> P6`, solo/personal default) or `WF_STANDARD` / `WF_CRITICAL` (`P0..P9`, enterprise/critical domains).
2. **Multi-Harness Hook Protocol & Tamper Evidence:** `internal/bridge/harness.go` translates Sen core decisions (`allow`, `deny`, `force_ask`, `continue`, `injectSteps`) across Antigravity, Claude Code (`.claude/settings.json` + `CLAUDE.md`), and Codex (`.codex/hooks.json`). Windows hooks pin the absolute `sen` path with an HMAC signature (`hookpin.go`); hook tampering is logged to sticky `.sen/harness_tamper.log` + out-of-workspace mirror.
3. **Unattended Autonomy, Decision Queue & `sen mission`:** `sen status --autonomy on` (human-only, mirrored outside workspace) auto-approves routine operations with audit logging and defers only DB schema/data deletion, secrets, and payments into HMAC-signed `.sen/decisions.json`. `sen mission` drives headless Claude Code / Codex item-by-item, grading strictly from the Sen ledger (`VERIFIED` tasks).
4. **In-Process Human Gate & Visible Console Challenge (`v1.8.1`):** Human-only commands (`--decide`, `--autonomy`, `mission start|run`), `--rekey-hmac`, and governance commands under autonomy require a real interactive console outside a mission AND a 6-character random confirmation code shown on the visible console device (`cmd/sen/human_gate.go`, `human_challenge*.go`).
5. **Pre-Execution Write Firewall & Targeted Pre-Push Security Audit Gate:** `PreToolUse` (`agy_hooks.go`, `agy_cmd_guard.go`, `agy_media_guard.go`, `prepush_target.go`) guards `.sen/`, hook configs, `NotebookEdit` (`notebook_path`), Codex `apply_patch` (including `*** Delete File:`), raw media, locked tests, and per-target pre-push/deploy `security-audit` checks (`git -C`, `cd`, fail-closed on ambiguous shells).
6. **Frictionless `WF_FAST` & In-Flight Narration:** In `WF_FAST` / `--express`, routine dev manifests and tooling configs (`package.json`, `go.mod`, `vite.config.*`, `tsconfig.json`, `.env.example`, etc.) are allowed without per-task `force_ask` spam, while real secrets, auth/payment/schema paths, and deletions remain gated. `BuildNarrationLanguageDirective` (`agy_lang.go`) and `AGENTS.md` enforce in-flight narration (1–2 sentences before edit/command tool batches) and 100% language mirroring.
7. **Linked Deterministic Standards:**
   - `SEN-STD-CODE-001` (`internal/standards/comment/`): diff-aware Go AST + JS/TS/Py comment checks.
   - `SEN-STD-SEO-001` (`internal/standards/seo/`): web SEO audit.
   - `SEN-STD-SEC-001` + `SEC-WEB-GUARD-01` (`internal/standards/security/`): anti-shortcut, adversarial boundary checks, comment-stripped `NODE_ENV` guard, pre-push fresh `security-audit` gate, and web anti-inspect checks.
   - `SEN-STD-CI-001` (`internal/standards/ci/`, `internal/verify/git_push.go`, `git_ci.go`): Trust-Once push & bounded CI watch.
   - `SEN-STD-DOC-001` (`internal/standards/docsync/`): proportional CHANGELOG <-> README sync gate at `sen done`.

## Package & Directory Map
- `cmd/sen/` — Entrypoint (`main.go`), 9 core commands + `mission` (`commands*.go`), in-process human gate & visible-console challenge (`human_gate.go`, `human_challenge*.go`, `terminal_*.go`).
- `internal/archive/` — Idle conversation auto-archiver (`config.go`, `discover.go`, `parse.go`, `render.go`, `sweep.go`, `scheduler.go`): 4h idle `.senchat.md` single-file backup across Antigravity/Claude/Codex with secret redaction, `rclone` cloud sync, and hidden Windows Task Scheduler (`sen archive`).
- `internal/mcp/` — Pure Go JSON-RPC 2.0 MCP server (`server.go`) exposed via `sen mcp` for safe IDE tool invocation without shell escaping.
- `internal/bridge/doctor.go` & `cmd/sen/commands_doctor.go` — Health diagnostics (`sen doctor`) and safe hook/ledger uninstall (`sen uninstall`).
- `internal/autonomy/` — Risk classification (`policy.go`) & HMAC-signed decision queue (`queue.go`).
- `internal/bridge/` — Multi-harness hook engine (`agy_hooks.go`, `harness.go`, `harness_wiring.go`, `hookpin.go`, `autonomy_policy.go`), command/media/push-target guards (`agy_cmd_guard.go`, `agy_media_guard.go`, `prepush_target.go`), language & in-flight narration (`agy_lang.go`), SSDS auto-activation (`agy_ssds_activation.go`), SDLC closure (`sdlc_closure.go`), templates & companions (`templates.go`, `companions.go`, `packages*.go`, `toolchain.go`, `updater.go`, `upstream_sync.go`).
- `internal/mission/` — Autonomous mission planner, runner, backend adapters, and morning report generator (`mission.go`, `runner.go`, `agents.go`, `report.go`, `detach_*.go`).
- `internal/ssds/` — Embedded immutable rulepacks (`versions/v1.0.0/`, `versions/v1.1.0/`), Dual-Mode detector (`detector.go`, `detector_brownfield.go`), 10-phase state machine, governance, blind review, traceability, and validators.
- `internal/standards/` — Deterministic checkers for `ci`, `comment`, `docsync`, `security`, and `seo`.
- `internal/storage/` — 8-table SQLite WAL store with evidence & governance hash chains.
- `internal/verify/` — Allowlisted binary verifier (`parsers.go`, `runner.go`, 10-min watchdog + process-tree kill), `ffprobe`, repo hygiene, Git push/CI, and `done_gate.go`.
- `internal/workspace/` — OS-profile HMAC key management (`config.go`, `userdirs_*.go`, `finalpath_*.go`), risk classification (`risk.go`), multi-project isolation (`isolation.go`, `layout.go`), CRLF-safe snapshots & byte-for-byte undo (`snapshot.go`, `integrity.go`).
- `tests/e2e/` — 24 end-to-end compliance, autonomy, multi-harness, and adversarial security regression suites (run via `go test -tags=sentest ./...`).
- `docs/` — Installation guides (`docs/installation/`), release notes (`docs/releases/`), specs (`docs/specs/`), standards (`docs/standards/`), and comprehensive reviews (`docs/reviews/`).

## Recent Review & Hardening
- See [docs/reviews/2026-12-18-sen-vn-comprehensive-review.md](reviews/2026-12-18-sen-vn-comprehensive-review.md) for the full architecture review, security audit (`NotebookEdit` `notebook_path`, `apply_patch` `*** Delete File:`, `isHardSecretOrRawFile` alignment, `SEC-SHORTCUT-02` comment-bypass fix), `WF_FAST` approval-fatigue reduction, and in-flight narration fix.
