# Changelog

All notable changes to **Sen-VN** are documented in this file.

## [Unreleased]

### Fixed
- Security (Antigravity plugin): the plugin hooks now call sen on PATH, the same hook commands that sen init writes, instead of the relative ./bin/sen. Before, if Antigravity ran plugin hooks in the open workspace, a repository that shipped its own bin/sen would have it executed at session start. The plugin therefore needs sen installed first. The bin/sen and bin/sen.cmd wrappers, kept for manual use, no longer run a sen or sen.exe file in the repository root, the Windows wrapper calls PowerShell by absolute path, and their cold-start build uses GOWORK=off and GOFLAGS=-mod=readonly; the Windows bootstrap also only accepts Go as a real executable. Known limitation, not yet fixed: on Windows, cmd.exe and CreateProcess look in the current directory before PATH, so a workspace that ships sen.exe, sen.cmd or sen.bat in its root can still be run in place of the real sen by hooks that call bare sen. This also affects the hooks written by sen init --agy-hooks (the installer's -ConfigureHooks and --hooks-config already write an absolute path and are not affected), and is scheduled for the next release. On macOS and Linux the PATH change closes the issue.
- Repository hygiene: sen init now adds the Codex project hook folder to the gitignore hygiene rules, and the push hygiene gate blocks committing it, like the Claude Code folder.
- sen init now always says whether it cleared the harness tamper log. When it does not, it prints the reason: no harness hooks were written, it runs inside a mission, or stdin is not an interactive console (for example Git Bash/mintty or an AI agent). Before, it skipped the log without a word, so users thought it was cleared while `sen verify` stayed blocked. When it clears the log, it now also reminds you to re-run `sen verify`: a problem that is still present is recorded again.
- Security (install scripts): the installers no longer guess whether they run from a clone. Before, they trusted the folder above the script or the current folder, so a piped install (curl | sh) or a script saved in a shared folder could build, install, or register as the global Antigravity plugin code that someone else had planted there. They now build from source and link the plugin only when you name the clone with --from-clone (shell) or -FromClone (Windows). setup.sh and setup.cmd pass their own folder, so cloning and running setup works as before but needs Go. Without the flag the installers always download the release and verify its SHA-256. With the flag they resolve the real path and require a Sen-VN go.mod and cmd/sen. They refuse symlinks or junctions, files owned by another user, and (shell) folders every user can write to; on Windows, broad write access only warns, because secondary drives grant it by default. They find Go by absolute path, build with GOWORK=off and GOFLAGS=-mod=readonly, install only the binary built in that run, and stop if the build fails or Go is missing. They never reuse an existing .cache/bin binary. A plugin link left by an older installer that points elsewhere is replaced with a warning. The Windows installer reads ACLs through .NET so it also works when Windows PowerShell 5.1 is started from PowerShell 7, and it restores CGO_ENABLED, GOWORK and GOFLAGS after building.

### Added
- GitLab CI for the primary repository: every push and merge request runs go vet, the full test suite with the sentest build tag and a production build on Linux. Linux is the required gate and the only place the shell installer tests run. A Windows job runs on the default branch and may fail without blocking, because gitlab.com Windows runners are still in beta and use more CI minutes.

### Changed
- Removed the author support and donation section, with its contact and bank details, from the READMEs.
- GitLab (gitlab.com/developer.fs.0110/Sen-VN) is now the primary repository. The READMEs, install guides, `plugin.json`, the install and bootstrap scripts, and the release check in `sen init --update` all point to GitLab instead of the old developerfs0110 GitHub repository, which does not exist. github.com/tunbhstudy/Sen-VN is now a read-only mirror of the same source. Prebuilt downloads come from the latest GitLab release, which needs a public project with build assets and `checksums.txt` attached. The download-source override is now `SEN_RELEASE_REPO` (`SEN_GITHUB_REPO` still works), and agents cannot set either one.
- `setup` now builds sen from source into `.cache/bin` of the clone (it passes its own folder to the installer, see the security note above). The installers no longer use a `sen.exe` in the repository root, because Sen treats that file as hook tampering.

### Fixed (docs)
- The READMEs now explain in plain terms what Sen does (requirement ledger, scope and test locks, real verification gate, human gate) and that it is not a sandbox. They add a basic workflow table for the core commands, a roadmap and direction section, and the GitHub mirror link. They also correct three claims: Sen does depend on two Go libraries (SQLite and x/sys), the current standard is v1.1.0, and there is a mission command besides the nine core commands. The GitHub Actions CI time limit is raised from 20 to 45 minutes so the full test suite can finish on slower runners. The READMEs no longer call the write firewall "physical" or the ledger "immutable": hooks and the CLI enforce the rules and the ledger is tamper-evident. The GitHub release workflow no longer runs on tag pushes; GitLab is the release source, so on the mirror it only runs by hand for a tag you type in.
- Added the MIT `LICENSE` file that the READMEs already referred to.
- Fixed the VS Code `sen verify` task, which ran without a task id or test command and always failed.
- Claude Code and Codex guidance now uses `sen init` hook wiring instead of hand-editing `CLAUDE.md`. Every install guide now says to run `sen init` in each project, and the uninstall steps cover the Claude Code and Codex hooks.

## [1.8.1] - 2026-12-15

### Fixed
- Security: human-only commands now require a real console (console mode on Windows, terminal attributes on Unix). Before, stdin redirected from NUL or /dev/null counted as an interactive terminal, so an agent or script could pass the human gate.
- The key re-signing option of sen status now always requires the human at an interactive terminal outside a mission, including legacy configs without a signature file, so an agent can no longer re-sign a forged config while autonomy is off.
- Security: human-only commands, key re-signing and governance commands under autonomy now also ask the human to type back a random confirmation code shown on the console device (not stdout), within 120 seconds. A hidden or minimized classic console window is refused before the code is shown, so an agent can no longer approve decisions by launching sen in a hidden console window (for example Start-Process with a hidden window style).
- Security: the agent hooks now treat launching sen through Start-Process, start, conhost, winpty or a new-console process flag as a human-only command, and scan PowerShell comma arrays and Python or Node argument lists for gated flags.
- The refusal message for human-only commands no longer suggests winpty. On Windows, type these commands in Windows Terminal, PowerShell, cmd or the IDE terminal.
- Test suites no longer write project keys, harness mirrors or tamper logs into the real user key folder: in-process tests use a temporary key directory, and only the test build of the sen binary honours a test key-directory variable (release builds ignore it).

## [1.8.0] - 2026-12-15

Spec: [docs/specs/2026-12-14-sen-v1.8-autonomy-multi-harness.md](docs/specs/2026-12-14-sen-v1.8-autonomy-multi-harness.md). Release notes: [docs/releases/v1.8.0.md](docs/releases/v1.8.0.md).

### Added
- **Multi-Harness Hooks:** `sen init` now wires Claude Code (.claude/settings.json + CLAUDE.md importing AGENTS.md) and Codex (.codex/hooks.json) by default via `--harness` (all|claude|codex|agy|none). One referee, three protocols: `sen brief --hook <Event> --harness <h>` translates Sen decisions to each harness's schema (Antigravity camelCase, Claude/Codex hookSpecificOutput). PreToolUse covers Bash, PowerShell, apply_patch and shell argv; agents can no longer rewrite hook configs.
- **Unattended Autonomy Mode:** `sen status --autonomy on` (human-only) or env `SEN_AUTONOMY` makes Sen auto-approve ordinary actions (with an audit trail) and never block on the user. Only 3 categories wait for a human: DB schema change / data deletion, secrets, payments. Governance self-approval stays denied.
- **Decision Queue:** critical actions are deferred into a queue instead of a blocking popup; the agent keeps working on everything else. Review with `sen status --decisions`, resolve with `sen status --decide "D-1=approve,D-2=reject"`.
- **Sen Mission Orchestrator:** `sen mission start --goal "..." --detach` splits a goal into a checklist and drives headless Claude Code / Codex (or a custom agent) item by item. An item counts as done only when the Sen ledger shows a VERIFIED task; rate limits rotate agents, failing items are undone and quarantined after 3 attempts, `sen mission stop` / `--until` stop safely, and `sen mission report` writes REPORT.md.

### Fixed
- **Windows CRLF-Safe Integrity** — LF/CRLF-only differences (git `core.autocrlf`) no longer count as drift; ignored build/IDE folders (.wrangler, .claude, .codex, ...) are excluded from the baseline; begin errors now explain how to recover.
- **Node Test Runner Support** — `node --test` is an allowed verify command (eval flags forbidden) and its pass count is parsed.
- **Proportional DOC-001 Gate** — missing README is advisory; CHANGELOG/README mismatch blocks only at `sen done`.
- Umbrella prompt cache stores only a SHA-256 hash (no plaintext prompt in the temp folder).
- Security hardening (independent review rounds 1-4): the in-process human gate checks argv directly, so shell metacharacters in earlier arguments cannot hide later flags; Sen hooks must match the generated template exactly (command, matcher, timeout, no extra keys); Claude global settings and Codex config.toml cannot disable hooks; a disable-then-restore leaves a sticky tamper log that only a human sen init can clear; the decision queue is HMAC-signed and hand-edited approvals are downgraded to pending; node verify rejects every env-file, config-file, preload and inspect flag variant.
- Security hardening round 5: the governance gate always applies the strongest reason (a routine flag can no longer mask a human-only flag) and ignores free-text values such as quotes and notes; an environment variable can only raise autonomy and a parent project's signed autonomy applies to nested projects; a tampered decision queue is re-fingerprinted from what the human sees and keeps a signed tamper warning; hook checks require plain tool-name matchers, a sen binary outside the project, no foreign PreToolUse or PermissionRequest hooks, and keep a copy of the harness record and tamper log outside the workspace; Codex TOML inline tables are understood without flagging unrelated webhook settings; nested Claude/Codex launches with alternate settings or permission bypass are blocked; node verify uses a flag allowlist and strips NODE_* variables.
- Security hardening round 6: the autonomy state is mirrored next to the project key outside the workspace, so a forged config cannot switch autonomy off; the key directory and home folder are resolved through the OS profile API instead of environment variables, with no in-workspace key fallback; hook matchers must be a raw tool-name list and the hook binary must be bare sen, the running sen, or live in an admin-only install folder; inherited autonomy stops at the git root; reading Claude/Codex config-directory variables is allowed while assigning them stays blocked.
- Security hardening round 7: project paths are canonicalized through the operating system's final-path lookup, so a subst drive or mapped-drive alias of a project resolves to the same key, autonomy state and harness record as the real path.
- Follow-ups after round 7: a new status option sets the signed verify/done timeout (30 to 7200 seconds, human confirmation required) instead of hand-editing the config; governance commands without a terminal are refused when the signed config or project key cannot be verified (fail-closed instead of treating autonomy as off); the Windows install guide explains why pipe characters in arguments break the cmd wrapper and how to call sen safely from PowerShell; the web SEO end-to-end test now declares its build script in the task scope.
- Pre-release review: a .senignore file written after the baseline can no longer hide edits to files already in the baseline (the deleted-file check now skips only Sen's built-in excluded folders and build artifacts); the release notes and autonomy guide state the remaining limits more precisely.

### Changed
- Version banner, plugin manifest and the generated AGENTS.md rules are now 1.8.0; the rules list the new timeout option of sen status.

## [1.7.1] - 2026-11-30

### Added
- **Documentation Sync Gate Standard (`SEN-STD-DOC-001`):** Embedded into `sen verify` and `sen done` (`internal/standards/docsync/checker.go`). Automatically cross-validates recent `CHANGELOG.md` features and new capabilities against both `README.md` and `README.vi.md`. Hard-blocks task completion if any new feature is missing from project documentation.

## [1.7.0] - 2026-11-28

### Added
- **Web Anti-Inspect Source Guard Standard (`SEC-WEB-GUARD-01`):** Enabled by default for all `web` projects in `sen verify` and `sen done` (`internal/standards/security/web_guard.go`). Enforces 2-layer protection (comment-stripped to prevent comment spoofing):
  1. **Build-time Obfuscation & Payload Encryption (`src/` -> `dist/`):** `javascript-obfuscator` (`rc4` string array encoding, `controlFlowFlattening`, `selfDefending`, `debugProtection`) + encrypted `<body>` payload rendering while keeping `<meta>`/JSON-LD in `<head>` for SEO.
  2. **Runtime DevTools Trap:** Right-click block (`contextmenu`), shortcut block (`F12` + `Ctrl/Cmd+Shift+I/J/C/U`), `debugger` trap + DevTools detection with DOM lock, plus `<head>` Console getter trap (`Object.defineProperty`) for pre-opened/detached DevTools, with `localhost`/`127.0.0.1` and mobile exemptions.
- **10-Minute Stalled Process Watchdog & Process-Tree Cleanup:** Upgraded `executeFilteredSubprocess` (`internal/verify/runner.go`) to terminate full child process trees on timeout (`taskkill /T /F` on Windows) and emit `[SEN WATCHDOG TIMEOUT]` diagnostics with the last 20 log lines for automatic diagnosis & repair; added mandatory `NotificationTimeoutSeconds: 600` (10 min) background stall inspection + auto-kill/fix/resume rule in `agy_lang.go`, `templates.go`, and `rules/AGENTS.md`.

## [1.6.0] - 2026-11-28

### Changed
- **Frictionless Autonomy (`PreToolUse` Accept-Spam Reduction):**
  - On `WF_FAST` personal projects (or `--express`), normal in-scope file edits (`edit_file`/`write_file`) are automatically allowed without per-call `force_ask` popups even for `LARGE` (>5 files) or `BUGFIX` tasks — backed by byte-for-byte `sen undo`, `sen verify`, and mandatory pre-push `security-audit`.
  - Added **Ask-Once-Per-File-Per-Task** (`consumeAskOnceMarker` in `.sen/snapshots/<taskID>/.asked_approvals`) for non-secret critical files (`auth`, `config`, `go.mod`, `package.json`, `.sql`, etc.) and **Ask-Once-Per-Task** for enterprise `LARGE` tasks, eliminating repeated popups when editing multiple sections of the same file.
  - Preserved strict `force_ask` brakes on truly high-impact boundaries: `WF_CRITICAL`, file deletion (`delete_file` / `--allow-delete`), hard secret/key files (`.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `id_ed25519`), and raw media.
- **Exclude Compiled Build Artifacts from `__BASELINE__`:**
  - Added `IsIgnoredArtifactFile` in `internal/workspace/snapshot.go` (`*.exe`, `*.dll`, `*.so`, `*.dylib`, `*.pdb`, `*.pyc`, `*.pyo`, `*.class`, `*.o`, `*.obj`, `*.a`, `*.lib`, `*.tmp`, `*.bak`) so rebuilding local binaries no longer causes false `out-of-scope file modified` errors or unnecessary `--sync-baseline` prompts.

## [1.5.1] - 2026-11-27

### Added
- **Visible Sen Version Banner on Every Invocation:**
  - CLI (`cmd/sen/main.go`): prints `[Sen-VN v<version>]` at the top of every non-hook CLI invocation (preserving pure JSON stdout for `sen brief --hook ...`) and dynamically renders `workspace.CurrentVersion` in usage help.
  - Antigravity Hooks (`internal/bridge/agy_lang.go`, `templates.go`, `rules/AGENTS.md`): prefixes `[Sen-VN v<version>]` into `SessionStart` / `PreInvocation` directives and instructs the agent to display `[Sen-VN v<version>]` at the start of every reply whenever Sen is active.

## [1.5.0] - 2026-11-27

### Added
- **Panoramic Multi-Part & Question Narration (Mode A):** Added `DetectMultiPartOrQuestionPrompt` and `BuildPromptNarrationDirective` in `internal/bridge/agy_lang.go` (wired into `PreInvocation` and auto-SSDS activation) so multi-item prompts (`1. 2. 3.`) or questions force reading all items upfront, answering every question and confirming understanding of all items in the opening response, executing already-agreed parts immediately, and pausing for confirmation before coding large new specs.
- **Mandatory Pre-Push/Deploy `security-audit` & Auto-Fix Gate for All Code Projects:** Added `internal/standards/security/audit_gate.go` (`HasFreshSecurityAudit`, `LatestVerifiedCodeEvidence`, `IsCodeDomainProfile`) and anchored `evidence_hash` into `sen sdlc review --phase P6`. Enforced across 3 layers for every `code`/`web` project (including `WF_FAST` personal mode):
  1. `sdlc_closure.go` (`sen verify` & `Stop` hook) mandates running `security-audit`, auto-fixing vulnerabilities (`<= 3` repair rounds + `sen verify`), and recording a fresh P6 `security-audit` PASS review before `sen done`.
  2. `sen done --push` (`done_gate.go` / `commands_exec.go`) rejects pushing if no fresh P6 `security-audit` matches the latest `VERIFIED` evidence hash (unless explicitly bypassed with human-approved `--skip-security`).
  3. `PreToolUse` (`agy_cmd_guard.go` / `agy_hooks.go`) blocks direct push/deploy commands (`git push`, `docker push`, `gh release create`, `vercel`, `netlify`, `fly`, `wrangler`, `railway`, `firebase`, `kubectl apply`, `helm`, `terraform apply`, `npm/cargo publish`, `twine upload`, including wrapped shell invocations) until a fresh `security-audit` passes; stale audits after subsequent code edits are automatically rejected.

## [1.4.0] - 2026-11-24

### Added
- **Dual-Mode Auto-Governance (`SSDS v1.1.0` + `WF_FAST`):** Added `WF_FAST` (`P5 -> P6`) alongside immutable `v1.0.0` so solo/personal tasks skip `P0..P3` documentation ceremony while keeping 100% of deterministic technical guardrails (`scope_files`, locked tests, real binary `tests_ran > 0`, Quarantine `<= 3`, `sen undo`). Auto-escalates to `WF_STANDARD`/`WF_CRITICAL` for team repos (`CODEOWNERS`, multi-service infra, `>= 5` git authors), critical domains, or explicit enterprise intent; configurable via `sen init --mode auto|personal|enterprise`.
- **Web SEO Engineering Standard (`SEN-STD-SEO-001 v1.0.0`):** Embedded rulepack and deterministic static Go checker (`12 REQUIRED` + `5 RECOMMENDED` rules covering `robots`, `sitemap`, `canonical`, `404`/`manifest`, `<html lang>`, title/description/OG/Twitter/viewport, `<h1>`, image `alt`, JSON-LD, and CWV signals) auto-enforced on `web` projects during `sen verify` and `sen done`.
- **Diff-Aware Detailed Code Comment Standard (`SEN-STD-CODE-001 v1.0.0`):** Embedded rulepack with Go AST (`go/parser` + `go/ast`) and TS/TSX/JS/JSX/Python structural scanner enforcing `CMT-FILE-01`, `CMT-FUNC-01`, `CMT-SYNC-01`, `CMT-BLOCK-01`, and `CMT-NOISE-01` strictly on newly created or modified files/functions against task snapshots (zero legacy penalty). `--skip-seo` and `--skip-comments` require `PreToolUse` `force_ask`.
- **Trust-Once Per-Project Auto-Push & Bounded Auto-Fix CI (`SEN-STD-CI-001 v1.0.0`):** Added `sen done --push [--allow-main] [--watch-ci]` and `sen status --approve-auto-push-main | --revoke-auto-push-main`. Grants permanent per-project `main`/`master` auto-push after one-time `force_ask` approval pinned via OS-level HMAC + remote URL + branch; enforces scoped staging (blocking `.env`/keys), blocks `--force`, watches GitHub Actions via direct `gh` subprocess with redacted logs and `[CI QUARANTINE 3/3]`.
- **Safe Legacy HMAC Re-Key & Antigravity Artifact Path Support:** Added `sen status --rekey-hmac` (`force_ask`, requiring intact SHA-256 & SQLite chains), allowed Antigravity internal `~/.gemini/antigravity/brain/` writes across drives in `PreToolUse`, and replaced `Get-FileHash` in `scripts/install-sen.ps1` with direct `.NET SHA256`.

## [1.3.0] - 2026-11-22

### Security & Hardening
- Hardened `.sen/config.json` and SQLite evidence/governance chains with OS-level 32-byte HMAC-SHA256 keys (`.sen/config.hmac`, `.sen/ledger.hmac`), anti-downgrade fail-closed checks, blind review path-traversal protection, `(cached)` `go test` rejection, expanded secret redaction, and portable HTTPS SHA-256 toolchain auto-installer.

## [1.2.0] - 2026-11-11

### Added
- **Native `SEN-STD-SDLC-001` (`SSDS v1.0.0`) Engine (`internal/ssds` & 9th Command `sen sdlc`):** Compiled all 7 Parts / 28 Sections of the SEN Software Development Standard into a deterministic Go engine (`classify`, `status`, `gate`, `review`, `approve`, `impact`, `exception`, `sync`, `version`) backed by 3 normalized SQLite tables (`ssds_project`, `ssds_phases`, `ssds_governance` — 8 WAL tables total).
- **Zero-Prompt Automatic Activation & Pre-Execution Write Firewall (`internal/bridge`):** `PreInvocation` auto-detects bilingual Vietnamese/English software requests (even in uninitialized folders), runs Brownfield Repo Audits (§2.3), bootstraps adaptive `WF_MICRO | WF_STANDARD | WF_CRITICAL` lifecycles, and injects the mandatory `[SSDS v1.0.0 — Đã kích hoạt tự động]` Workflow Declaration banner, while `PreToolUse` and `sen begin` physically block premature code writes in `P0..P3`.
- **27 Engineering Roles, Honest Review, 6-Link Traceability, CIA & Time-Bounded Exceptions:** Enforced `author_role != reviewer_role`, automatic `INDEPENDENT_AI_REVIEW -> SELF_REVIEW` downgrade disclosure without an independent `--ref`, SHA-256 baseline locking on approved `P1`/`P2` docs requiring 10-dimension `CIA-*` records (§17), 6-link `docs/traceability-matrix.md` verification (§16), anti-fake-PASS QA checks (§11/§20), `WF_CRITICAL` `force_ask` brakes even under `--express` (§21), and `EXC-*` expiration gates (§27).
- **Multi-Project Isolation & Independent SSDS Standard Versioning:** Added target-path nearest-project resolution (`workspace.ResolveNearestProjectRoot`), CLI `--project <dir>`, subproject crossing prevention (`CheckNoSubprojectCrossing`), per-project SHA-256-signed `ssds_version` pinning preserved across `sen init` / `--express`, read-only `--check`, user-approved `--upgrade`, and instant `--rollback`.
- **Global Antigravity Hook Installer Merge:** Updated `scripts/install-sen.ps1` (`-ConfigureHooks`) and `scripts/install-sen.sh` (`--no-hooks`) to merge `"sen-vn"` lifecycle hooks cleanly into `~/.gemini/config/hooks.json` without overwriting other user hooks.

## [1.1.0] - 2026-11-11

### Added
- **3-Tier Deterministic Task Sizing (`SMALL` / `MEDIUM` / `LARGE`):** Upgraded `ComputeRisk` / `ComputeRiskWithOpts` in `internal/workspace/risk.go` to classify tasks into `SMALL` (`<= 2` standard files), `MEDIUM` (`3–5` files), and `LARGE` (`> 5` files, `BUGFIX`, `--allow-delete`, or critical auth/payment/DB/CI paths) while keeping the frozen 5-table SQLite schema unchanged.
- **Autonomous `--express` (*"Làm luôn đi"*) Mode with Tamper-Proof Config Guard:** Added `express_mode` to SHA-256-signed `.sen/config.json`, automatic intent detection (`"làm luôn đi"`, `"lam luon di"`, `"just do it"`, `"chạy thẳng"`) in `PreInvocation`, and safety gates in `PreToolUse` forcing human confirmation (`force_ask`) on destructive (`--allow-delete`), critical (`.env`, `auth/`, `payment/`, DB migration), or tampered-config edits.
- **Bounded Repair Loop (`<= 3` Rounds / `[QUARANTINE 3/3]`) & Dialectical Audit (`sen-dialectical`):** Added consecutive failure counting on `evidence`, immediate quarantine blocking on the 4th attempt, `Stop` hook loop-prevention (`allow` when quarantined), human unlock via `sen status --approve`, and the progressive `sen-dialectical` skill (**Thesis -> Antithesis -> Synthesis** + **Resource Cost** table).
- **Workflow Skill Capture (`sen-skill-capture`) & Multi-Domain Profiles (`--profile`):** Added `sen-skill-capture` skill and `DomainProfile` auto-detection (`code`, `web`, `video`, `media`, `docs`) so non-code workspaces (`docs`, `video`, `media`) verify and pass `sen done` cleanly without requiring dummy unit-test suites.
- **Video Production Integrity (Immutable Raw Media Lock + `ffprobe` Referee):** Locked `raw/`, `master/`, `footage/`, and `originals/` media files (`>10MB` tracked via zero-copy `size + mtime_ns`), blocked destructive/in-place `ffmpeg` raw overwrites in `PreToolUse`, and added `internal/verify/ffprobe.go` (`MEDIA` strength) rejecting corrupt/0-stream outputs even when `ffprobe` exits `0`.
- **Auto-Install Companion Bundle, Fork Fallback & Optional Packs (`packages.lock.json` + `--update`):** Added `sen init --install-companions`, `sen init --packs list|all|<csv>`, embedded offline skills (`archify`, `voicestudio`, `video-subtitles-effects`, `sen-dialectical`, `sen-skill-capture`), automatic `developerfs0110/...` Git fork fallback pinned by commit, skip-existing protection (`[exists]`), enhanced `.sen/delivery-report.md`, and atomic `.bak`-backed updates via `sen init --update` (`install-sen.ps1 -Update` / `install-sen.sh --update`).

## [1.0.0] - 2026-11-11

### Added
- **Frozen 8-Command Go CLI (`cmd/sen`):** Implemented `init`, `brief`, `intake`, `begin`, `verify`, `undo`, `done`, and `status` using pure-Go `modernc.org/sqlite` (zero CGO, zero external LLM dependencies).
- **5-Table SQLite WAL Ledger (`internal/storage`):** Created `rules` (`<= 20` hard cap with `--replace`/`--delete`), `requirements` (`R1..Rn`, `R_sec`, `R_law`), immutable `tasks`, `snapshots`, and canonical-JSON SHA-256 hash-chained `evidence` (`GENESIS` -> `entry_hash`).
- **Git-Independent Workspace Integrity & Undo (`internal/workspace`):** Added `__BASELINE__` manifest tracking (advancing cleanly on `VERIFIED` tasks), `>10MB` media copy-skip (`size + mtime_ns` tracking), NTFS junction/symlink escape rejection, pre-existing test SHA-256 locking (`is_locked_test = 1`), deterministic `ComputeRisk`, and byte-for-byte `sen undo`.
- **Direct Subprocess Verification & `done` Gate (`internal/verify`):** Enforced safe `PATH` binary resolution (blocking shell interpreters, `%TEMP%`/workspace spoofing, and non-Node `.cmd`/`.bat` wrappers), child environment scrubbing, secret redaction (`[REDACTED]`), empty-test rejection across `go test`, `pytest`, and `jest`/`vitest`, `TEST`-strength enforcement on `BUGFIX` tasks, and 100% SQL requirement coverage in `sen done`.
- **Native Antigravity Plugin & Zero-Build Packaging:** Added `plugin.json`, root `hooks.json` (with plugin `cwd` -> user workspace isolation), `rules/AGENTS.md`, `skills/sen-setup/SKILL.md`, cross-platform zero-build smart wrappers (`bin/sen.cmd`, `bin/sen`, `scripts/bootstrap-sen.ps1`), HTTPS SHA-256 installers (`scripts/install-sen.ps1`, `scripts/install-sen.sh`), and GitHub Actions CI + 6-target Multi-OS Release workflows (`.github/workflows/ci.yml`, `.github/workflows/release.yml`).
