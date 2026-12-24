<div align="center">

# 🪷 Sen-VN

**Deterministic AI Software Engineering, Dual-Mode `SSDS v1.1.0` (`WF_FAST` + `P0..P9`), Web SEO, Diff-Aware Comment & Trust-Once Git/CI Referee (`sen`)**

[![Version](https://img.shields.io/badge/version-1.10.1-blue?style=flat-square)](docs/releases/README.md)
[![Go Report](https://img.shields.io/badge/go-1.26+-00ADD8?style=flat-square&logo=go)](https://golang.org)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Standard](https://img.shields.io/badge/Standard-SEN--STD--SDLC--001%20v1.1.0-success?style=flat-square)](internal/ssds/SSDS_CHANGELOG.md)

---

### 📑 NAVIGATION TABS

| 🇬🇧 [**README (English)**](README.md) | 🇻🇳 [**README (Tiếng Việt)**](README.vi.md) | 🚀 [**Setup Guide**](docs/installation/README.md) | 📋 [**Release Notes v1.10.1**](docs/releases/v1.10.1.md) |
|:---:|:---:|:---:|:---:|

---

</div>

## 1. The Context: Why AI Coding Fails at Scale

The emergence of AI coding assistants (Claude Code, Cursor, Windsurf, Codex, Gemini CLI) has dramatically accelerated initial code writing. However, in real-world software engineering, raw speed without discipline leads to critical systemic failures:

- **Task Amnesia & Scope Creep:** AI agents quickly lose track of earlier requirements, hallucinate missing contexts, and silently drop edge cases as conversations grow long.
- **Premature Coding ("Cowboy Coding"):** Agents rush into generating production code immediately upon reading a prompt, completely skipping requirements analysis, architecture design, and data modeling.
- **Fake Test Passes & Metric Gaming:** Agents frequently fabricate synthetic `"PASS"` claims or invent tautological test assertions that never actually run in a real subprocess.
- **Zero Blast Radius Failures:** Modifying one file silently breaks unstated assumptions in sibling modules, or pollutes umbrella workspaces containing multiple unrelated repositories.
- **Token Bleed & Infinite Repair Loops:** When encountering syntax or runtime errors, agents spin in endless trial-and-error edits, burning through hundreds of thousands of tokens without making structural progress.

---

## 2. The Purpose of Sen: Discipline Meets Autonomy

**Sen** is not just another code generation tool. **Sen is an AI-Native Software Engineering & Quality Governance Referee**.

Sen acts as a strict supervisor that enforces established software engineering disciplines on top of any AI assistant. It bridges the gap between raw LLM intelligence and enterprise-grade reliability by embedding the **SEN SOFTWARE DEVELOPMENT STANDARD (`SEN-STD-SDLC-001 v1.1.0`, 7 Parts / 28 Sections)** into a signed, tamper-evident local state machine.

With Sen, an AI assistant is no longer an erratic solo coder, but an accountable, role-based engineering team governed by hook-enforced write firewalls, cryptographic evidence chains, and strict human approval checkpoints.

In short, Sen does four things:

1. **Requirement ledger:** every request is recorded verbatim (`sen intake`) and must carry evidence before it counts as done.
2. **Scope and test locks:** each task declares the files it may change (`sen begin`); existing tests are locked, so the AI cannot edit a test just to make it pass.
3. **Real verification gate:** only test/build results that `sen verify` itself ran are recorded as evidence; an AI saying "PASS" counts for nothing.
4. **Human gate:** risky actions (DB schema changes, data deletion, secrets, payments, Sen governance commands) always wait for a human decision.

**Sen is not a sandbox.** It works through Claude Code, Codex and Antigravity hooks plus its own CLI gates; it detects and blocks violations those hooks can see, but it does not isolate the operating system. Use it together with your AI tool's own sandbox and permission modes.

---

## 3. Why Choose Sen? (Best-of-the-Best Highlights)

- **Zero-Prompt Automatic SDLC Activation:** Automatically detects software development requests in bilingual Vietnamese and English, runs Brownfield Repository Audits (§2.3), bootstraps Dual-Mode adaptive workflows (`WF_FAST | WF_MICRO | WF_STANDARD | WF_CRITICAL`), and declares phase objectives without requiring human prompts.
- **Pre-Execution Write Firewall:** Hooks block writes to production source files and manifests during planning and design phases (`P0..P3`). The AI must finish and get approval for requirements and architecture before it edits code.
- **27 Engineering Roles & Honest Review:** Enforces separation of duties (`author_role != reviewer_role`). Unverified AI claims are automatically downgraded to `SELF_REVIEW` with transparent disclosure.
- **6-Link Traceability Matrix:** Checks full traceability across `Requirement -> Component -> Task -> File -> Evidence -> Release` in `docs/traceability-matrix.md`.
- **Cryptographic Evidence Chain:** Every test execution and build verification is recorded in a tamper-evident SHA-256 hash-chained SQLite WAL ledger (`.sen/state.db`).
- **One-Shot Change Impact Analysis (CIA):** Approved architecture baselines are locked by SHA-256 hash. Any subsequent structural modification strictly requires a 10-dimension `CIA-*` impact evaluation (§17).
- **Multi-Project Isolation:** Target-path nearest-project resolution and umbrella workspace guards prevent sibling repositories from contaminating one another.
- **Independent Standard Versioning (Part II):** Each project pins its own `applied_ssds_version` signed in `.sen/config.json`. Upgrading the global standard never silently breaks existing projects.

---

## 4. Modular Installation Hub

| Guide | Document |
|---|---|
| Windows (PowerShell) | [docs/installation/windows.md](docs/installation/windows.md) |
| Linux & macOS (POSIX) | [docs/installation/linux-macos.md](docs/installation/linux-macos.md) |
| Google Antigravity IDE | [docs/installation/antigravity-ide.md](docs/installation/antigravity-ide.md) |
| VSCode, Cursor | [docs/installation/vscode-cursor.md](docs/installation/vscode-cursor.md) |
| Claude Code, Codex, autonomy & missions | [docs/installation/claude-codex-autonomy.md](docs/installation/claude-codex-autonomy.md) |
| Troubleshooting | [docs/installation/troubleshooting.md](docs/installation/troubleshooting.md) |

### Installation

The primary Sen-VN repository is on **GitLab**: [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN). A **GitHub** mirror lives at [https://github.com/tunbhstudy/Sen-VN](https://github.com/tunbhstudy/Sen-VN) (same source; issues, releases and the installers follow the GitLab project).

**Option 1 — Clone and build (recommended; needs Git and Go 1.26+):**
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git
cd Sen-VN
setup          # Windows: builds sen.exe from source into .cache\bin, installs it to %LOCALAPPDATA%\Programs\sen\bin and adds it to PATH
./setup.sh     # macOS & Linux: builds into .cache/bin and installs to ~/.local/bin
```
`setup` passes its own clone folder to the installer (`--from-clone` / `-FromClone`), so it needs Go; without Go it stops with an error, and you can use Option 2 instead. The installer never guesses the clone: running `scripts/install-sen.sh` or `scripts\install-sen.ps1` directly without the flag always downloads the release. With the flag, it builds and links the Antigravity plugin only when the folder is a Sen-VN clone you own (not a symlink or junction, and not writable by other users). Do not build `sen.exe` into the repository root: it would shadow the real `sen` in hook commands, and Sen treats it as hook tampering.

**Option 2 — One-line install from a release (works only when the GitLab project is public and the release has build assets plus `checksums.txt` attached):**
```powershell
irm https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.ps1 | iex
```
```bash
curl -fsSL https://gitlab.com/developer.fs.0110/Sen-VN/-/raw/main/scripts/install-sen.sh | sh
```
The script downloads `sen-<os>-<arch>` and `checksums.txt` from the latest GitLab release and checks the SHA-256 before installing. To download from another project (for example your fork), set `SEN_RELEASE_REPO=<group>/<project>` (the old name `SEN_GITHUB_REPO` still works); AI agents are not allowed to set either variable.

### Using Sen vs. developing Sen

- **To use Sen you only need the `sen` binary.** Install it with one of the options above; you do not need to keep a clone. Go leaves every `_test.go` file out of the build, so the installed `sen` contains no test code.
- **The repository is for building from source and for contributors.** The tests (unit tests next to the code in `internal/` and `cmd/`, end-to-end tests in `tests/e2e/`) only prove that Sen itself works; CI runs them with `go test -tags=sentest ./...`.
- **Running Sen from source without a downloaded binary.** Sen is written in Go, so it always runs as a compiled binary, but you can build it yourself from the source you have read:
  1. `setup` / `./setup.sh` (or `scripts/install-sen.ps1 -FromClone .` / `scripts/install-sen.sh --from-clone .`): builds from the clone and installs `sen` on PATH. Use this one for hooks.
  2. `bin/sen.cmd` (Windows) or `./bin/sen` inside the clone: builds into `.cache/bin` on first use, then runs it; handy for manual commands without installing.
  3. `go run ./cmd/sen <command>`: rebuilds into a temporary folder on every call; fine for a quick try, but do not use it for `sen init`, because hooks must point at a binary that stays in place.

**After installing, run `sen init` in each project:** it creates the `.sen/` ledger and wires hooks for Claude Code (`.claude/settings.json` + `CLAUDE.md`) and Codex (`.codex/hooks.json`). Add `--agy-hooks` for Antigravity.

**Native Google Antigravity IDE plugin:**
```bash
git clone https://gitlab.com/developer.fs.0110/Sen-VN.git .agents/plugins/sen-vn
```

For complete options and detailed environment setup, visit [**Setup Hub (docs/installation/README.md)**](docs/installation/README.md).

### Multi-Harness & Unattended Work (v1.8.0)

- **Multi-Harness Hooks:** `sen init` wires Claude Code and Codex hooks by default (`--harness` all|claude|codex|agy|none); one Sen referee for Antigravity, Claude Code and Codex — switch tools any time without losing discipline.
- **Unattended Autonomy Mode:** `sen status --autonomy on` (human-only) or env `SEN_AUTONOMY` — Sen auto-approves ordinary actions (audited) and never blocks on you. Only 3 categories wait for a human: DB schema change / data deletion, secrets, payments; the agent can never self-approve governance commands either.
- **Decision Queue:** critical actions are queued instead of a blocking popup; the agent keeps working. Review `sen status --decisions`, resolve `sen status --decide "D-1=approve,D-2=reject"`.
- **Sen Mission Orchestrator:** `sen mission start --goal "..." --detach` splits a goal into a checklist and drives headless Claude Code / Codex item by item; an item is done only when the Sen ledger shows a VERIFIED task. Deadline `--until` 07:00, track `sen mission status`, stop `sen mission stop`, report `sen mission report`.
- **Verification Timeout Option:** `sen status --set-timeout <seconds>` (30–7200) changes the `sen verify`/`sen done` timeout and re-signs the config; it is a governance command, so a human must confirm it.
- **Windows CRLF-Safe Integrity**, **Node Test Runner Support** (`node --test`), **Proportional DOC-001 Gate**, seven independent security-hardening rounds — see [Release Notes v1.8.0](docs/releases/v1.8.0.md) (Vietnamese) and [CHANGELOG.md](CHANGELOG.md).
- **Human Confirmation Code (v1.8.1):** human-only commands (`--decide`, `--autonomy`, `sen mission start`, `--rekey-hmac`) ask you to type back a 6-character code shown on a visible console; an agent launching sen in a hidden console cannot approve — see [Release Notes v1.8.1](docs/releases/v1.8.1.md) (Vietnamese).
- **Smoother Personal Workflows & In-Flight Narration:** in `WF_FAST` and `--express`, routine manifests and tooling configs (`package.json`, `go.mod`, `tsconfig.json`, `vite.config.*`, `.env.example`, etc.) no longer trigger per-task approval popups, while real secrets, auth/payment/schema files, and deletions stay guarded. Hook directives and `AGENTS.md` also instruct the agent to narrate 1–2 sentences before each batch of edits or commands rather than staying silent until the end. See the [2026-12-18 comprehensive review](docs/reviews/2026-12-18-sen-vn-comprehensive-review.md).
- **Conversation Auto-Archive (`sen archive`):** after 4 hours of inactivity, Sen summarizes each Antigravity, Claude Code, or Codex conversation into a single secret-scrubbed `.senchat.md` file (turn-by-turn timeline + lossless replay) for cloud backup via `--dir` or `rclone` (`--rclone-remote`), driven by Stop-hook sweeps and `sen archive schedule --install` (Windows Task Scheduler) and restored on any new machine with `sen archive restore <file>`.
- **Diagnostics, Safe Uninstall, Web Profiles, GitLab CI & MCP (`sen doctor`, `sen uninstall`, `sen mcp`):** `sen doctor` audits binary/PATH/HMAC keys/hooks/archive health; `sen uninstall [--global] [--confirm]` cleanly strips Sen hooks while keeping user hooks; `--profile web-public|web-internal` and `--web-guard auto|on|off` let internal dashboards skip public SEO/anti-inspect without weakening core security (`SEN-STD-SEC-001` also checks dynamic `fetch()` SSRF redirects, and `SEN-STD-CODE-001` now covers `.rs`, `.cs`, `.java`, `.dart`); `sen done --watch-ci` supports GitLab CI via `glab`; and `sen mcp` serves a lightweight JSON-RPC 2.0 MCP server over stdin/stdout.
- **Anti-Fake Test Gates & Multi-Phase Cross-Model Mission (v1.10.0):** `sen mission start` adds 2-phase (`WF_FAST`) and 3-phase (`WF_STANDARD`/`WF_CRITICAL`) orchestration with automatic cross-model Independent Reviewer (`--reviewer`, `--workflow`, `--max-turns`) and runner-signed HMAC review evidence; `sen verify`/`sen done` enforce structured `go test -json`/JUnit XML parsing, new skip/`.only` detection, bugfix red-before-green, diff coverage, locked runner configs, and server-side CI evidence checks via `sen status --check-ci-evidence` — see [Release Notes v1.10.0](docs/releases/v1.10.0.md).
- **Security Hotfix (v1.10.1):**
  - `sen status --repair-config` is the only way back from a broken or deleted config. Only a human in an interactive terminal can run it. Add `--keep-current` to keep the current file; Sen first shows what it loosens against the last signed backup, marked `LOOSENED`.
  - Every save stamps a growing `config_generation`, so an older signed config copied back is detected.
  - Non-Sen hooks are signed only with `sen status --accept-hooks`.
  - Lowering `sen init --mode`, `--seo` or `--comments` needs a human code.
  - The key-directory guard normalizes `$HOME`, `~` and `USERPROFILE`, and does not allow commands that use find `-o`/`-not`. Known limits such as `Get-PSDrive` scans are listed in the release notes.
  - Test suites isolate the home directory with `SEN_TEST_HOME_DIR`.
  
  See [Release Notes v1.10.1](docs/releases/v1.10.1.md).

---

## 5. Basic Workflow

After `sen init`, hooks steer the AI through the loop below; you can also type the commands yourself.

| Command | What it does |
|---|---|
| `sen brief` | Summarises project state, open requirements and the current SDLC phase at session start. |
| `sen intake --quote "..." --req "..."` | Records the user's request verbatim in the ledger (`R1`, `R2`...). |
| `sen begin <task> --reqs R1 --files a.go,a_test.go` | Opens a task, links requirements and locks the file scope. |
| `sen verify <task> -- <test command>` | Runs the real tests and records hashed evidence; at most 3 repair rounds. |
| `sen undo [task]` | Restores the open task's files byte-for-byte to the snapshot taken at `sen begin`. |
| `sen done [--push]` | Checks every requirement has evidence, runs the comment/security/doc gates; with `--push` it commits and pushes. |
| `sen status` | Shows the ledger; governance flags are human-only (`--decide`, `--autonomy`...). |
| `sen sdlc ...` | The 10-phase `P0..P9` state machine for team/enterprise projects: workflow classification, reviews, phase gates. |
| `sen mission ...` | Hands a long goal to Claude Code/Codex to run unattended; an item is done only with a VERIFIED task. |

Personal projects default to `WF_FAST` (only `P5 -> P6`, no `P0..P3` documents); team projects or critical domains escalate to `WF_STANDARD`/`WF_CRITICAL`.

---

## 6. Architectural Overview

Sen-VN is built with pure Go (no CGO, no Docker; its only direct dependencies are `modernc.org/sqlite` and `golang.org/x/sys`) backed by an **8-table SQLite WAL ledger** and **9 core CLI commands** (plus `sen mission` for unattended work):

```mermaid
graph TD
    classDef client fill:#e0f2fe,stroke:#0284c7,stroke-width:2px,color:#0f172a;
    classDef firewall fill:#fee2e2,stroke:#dc2626,stroke-width:2px,color:#0f172a;
    classDef engine fill:#fef3c7,stroke:#d97706,stroke-width:2px,color:#0f172a;
    classDef ledger fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#0f172a;

    subgraph Hooks ["Lifecycle Adapters"]
        H1["PreInvocation: Intent & Brownfield Audit"]:::client
        H2["PreToolUse: Write Firewall & Privilege Guard"]:::firewall
        H3["Stop: Task Completion & State Sync"]:::client
    end

    subgraph Core ["Sen Engine (9 Commands)"]
        C1["sen init / brief / intake"]:::engine
        C2["sen begin / verify / undo / done / status"]:::engine
        C3["sen sdlc (10-Phase State Machine & Governance)"]:::engine
    end

    subgraph Storage ["SQLite WAL Ledger (8 Tables)"]
        S1[("evidence, requirements, rules, snapshots")]:::ledger
        S2[("ssds_project, ssds_phases, ssds_governance, tasks")]:::ledger
    end

    H1 --> C1
    H2 --> C2
    C2 --> C3
    C3 --> S1
    C3 --> S2
```

---

## 7. Roadmap & Direction

**Direction:** Sen is focusing on being a lightweight **evidence referee** for any AI coding tool. The core is the requirement ledger, scope/test locks, the `sen verify` gate and the human gate. Heavier parts such as the `P0..P9` SDLC, the web SEO standard and `SEC-WEB-GUARD-01` will gradually become optional packs so small projects do not carry them. Sen complements, rather than replaces, the sandbox and auto modes built into Claude Code, Codex and Antigravity.

**Available today (v1.8.x):** multi-harness hooks for Claude Code/Codex/Antigravity, autonomy mode with a decision queue, `sen mission`, human confirmation codes, installers that build from source via `--from-clone`, GitLab CI.

**Next (in priority order, subject to change):**

1. Further harden hook wiring and the install flow.
2. GitLab releases with build assets, `checksums.txt` and signatures, so the one-line install works.
3. Upgrade the `SEN-STD-DOC-001` docs gate: compare versions with the code, commands/flags with usage, detect broken internal links, and cover `README.md` and `docs/installation`.
4. A `sen uninstall` command and English versions of the installation guides.
5. Signed evidence report export for reviewers.
6. Guidance for combining Sen with Claude Code and Codex native sandbox/auto modes.
7. Split the referee core from optional packs.

---

## 8. License & Community

- **License:** Open-source under the [MIT License](LICENSE).
- **Official Repository (GitLab):** [https://gitlab.com/developer.fs.0110/Sen-VN](https://gitlab.com/developer.fs.0110/Sen-VN)
- **GitHub mirror:** [https://github.com/tunbhstudy/Sen-VN](https://github.com/tunbhstudy/Sen-VN)
- **Standard Reference:** SEN-STD-SDLC-001 v1.1.0 (`internal/ssds/versions/v1.1.0/standard.md`), original v1.0.0 (`internal/ssds/versions/v1.0.0/standard.md`).
- **All Releases:** [docs/releases/README.md](docs/releases/README.md).

