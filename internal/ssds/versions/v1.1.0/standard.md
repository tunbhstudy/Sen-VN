# SEN SOFTWARE DEVELOPMENT STANDARD (SSDS)
- **Standard ID:** `SEN-STD-SDLC-001`
- **Version:** `1.1.0`
- **Owner:** `Sen Core Engineering`
- **Classification:** `System-level Engineering Standard`
- **Scope:** All software development projects handled by Sen (Dual-Mode: Personal Fast & Industrial Full SDLC)

## PART I – PURPOSE AND GOVERNANCE
### 1. PURPOSE
- **1.1 Objective:** Ensure all software developed by Sen follows a disciplined, repeatable, measurable, secure, and maintainable engineering process calibrated proportionally to project scale and risk.
- **1.2 Fundamental Principle:** *Build the correct software, not merely working code.* Every project must satisfy real requirements and be validated with objective, deterministic evidence before completion is claimed.
- **1.3 Applicability:** Applies to all 15 software categories across personal, solo, team, and enterprise workflows.

### 2. STANDARD HIERARCHY AND AUTHORITY
- **2.1 Priority Order:** (1) Applicable laws, safety & security obligations -> (2) Explicit user instructions & approved project decisions -> (3) SSDS & Linked Engineering Standards (`SEN-STD-SEO-001`, `SEN-STD-CODE-001`, `SEN-STD-CI-001`) -> (4) Project-specific requirements & architecture -> (5) Engineering best practices.
- **2.2 Project-Specific Adaptation & Brownfield Inspection (§2.3):** Preserve working functionality; inspect existing repo structure before altering code.

## PART II – AUTOMATIC DUAL-MODE ACTIVATION
### 3. PROJECT DETECTION AND DUAL-MODE WORKFLOW ACTIVATION
- **3.1 Mandatory Activation:** Activate SSDS automatically on software requests without requiring manual reminders.
- **3.2 Classification & Risk:** Classify into `Greenfield | Brownfield | Maintenance | Migration | Integration | Prototype | Research` and assess 8 risk dimensions.
- **3.3 Dual-Mode Workflow Selection (`WF_FAST | WF_MICRO | WF_STANDARD | WF_CRITICAL`):**
  - `WF_FAST` (*Nhanh–Chắc–Chuẩn*): Phases `P5 -> P6`. Eliminates `P0..P3` boilerplate documentation locks for daily personal/solo builds while keeping 100% of deterministic technical guardrails (file-scope firewall, locked tests, raw media lock, real binary test verification `tests_ran > 0`, Quarantine `<= 3`, `sen undo`, `SEN-STD-CODE-001`, `SEN-STD-SEO-001`, `SEN-STD-CI-001`). `P6` closes automatically in `sen done` only after local and optional CI gates pass; CI failure keeps `P5` open for immediate repair.
  - `WF_MICRO`: Phases `P1 -> P3 -> P5 -> P6 -> P8` (explicit override or legacy v1.0.0).
  - `WF_STANDARD`: Full 10-phase industrial lifecycle (`P0..P9`) auto-selected for multi-author/team repos (`CODEOWNERS`, multi-service infra, `>= 5` git authors) or explicit enterprise requests.
  - `WF_CRITICAL`: Full 10-phase lifecycle with mandatory `force_ask` brakes for fintech, payments, healthcare, authentication/RBAC, migrations, and irreversible production data changes (under `governance_mode=auto` or `enterprise`).
- **3.4 Compact & Full Declaration:** Emit a concise 1–2 line declaration for `WF_FAST` and the full structured Workflow Declaration for `WF_STANDARD`/`WF_CRITICAL`.

## PART III–VII – ROLES, PHASES, QUALITY & LINKED STANDARDS
- **§4–§14:** Retains all 27 roles and Phases `P0..P9` from `v1.0.0` (100% backward-compatible).
- **§15.1 Linked Web SEO Standard (`SEN-STD-SEO-001`):** Automatically enforced for `web` profile projects at `sen verify` and `sen done`.
- **§15.2 Linked Code Comment Standard (`SEN-STD-CODE-001`):** Diff-aware enforcement of file headers, function/component doc-comments, signature-doc sync, logical block comments, and anti-noise filtering on all newly created or modified source files.
- **§15.3 Linked Git & CI Standard (`SEN-STD-CI-001`):** Cryptographic OS-level HMAC Trust-Once approval for `main`/`master` auto-push, scoped staging (blocking `.env`/keys), and bounded `<= 3`-round `gh` CI Auto-Fix loop.
- **§16–§28:** Retains 6-link traceability (`WF_STANDARD`/`WF_CRITICAL`/`WF_MICRO`), CIA baseline locking, honest evidence reporting, authority levels, and time-bounded `EXC-*` exceptions.
