# Talaria 15-Milestone Codebase Refactoring Plan (v3 — Risk-Hardened, Milestone-Based)

> **Layout:** this file is the **master plan** (decisions, facts, risks, principles, milestone map). Per-milestone scope, **test plans**, entry/exit criteria and rollback live in [`docs/refactor/`](docs/refactor/README.md) (M00–M14).

```
📊 Pre-Change Report: Full Codebase Decoupling & Function Decomposition (15 milestones, M00 = Safety Net)
───────────────────────────────────────────────────────────────────────────────
⚡ Speed impact       : scan time unchanged (scanners untouched until M12). Report generation adds
                        allocation for normalized findings — bounded by a benchmark gate (<= +10% time/allocs).
📉 FP rate change     : target = none. PROVEN by golden/differential tests, not assumed.
                        The ONE intentional exception is the severity-counter reconciliation (M03),
                        which is isolated into its own labeled milestone.
🏗️  Architecture risk  : HIGH (managed via 15 small, test-gated, independently mergeable milestones, strangler migration)
🎯 New vectors added  : none — pure architectural refactor
🔍 Vectors that could be missed : detection regressions in scanners that currently have NO tests
                        (38 files). Mitigated by mandatory characterization tests (M11) BEFORE decomposition (M12–M14).
───────────────────────────────────────────────────────────────────────────────
Recommendation: proceed ONLY after M00–M02 exit criteria are green
```

> [!IMPORTANT]
> **What changed vs. v1 and v2 of this plan**
> 1. v1 claimed "existing JSON/SARIF golden checks". **None exist** (no `testdata/`, no `*golden*`). M00–M02 now build them.
> 2. v1 treated `countFindingsBySeverity` (cmd) and `PrintSummary` (core) as exact duplicates. **They are not** (see §Verified Facts). Unifying them is a behavior change and is handled explicitly in **M03**.
> 3. v1 migrated reporting in one big bang. v2+ uses a **strangler pattern**: migrate one section at a time, old path kept until the golden gate is green (M06, M07).
> 4. v1 had no test scenarios. Every milestone now has numbered test scenarios (`T<group>.<part>.<n>`), scoped per milestone file.
> 5. v1 said "zero runtime overhead". `NormalizedFindings()` allocates; that is now measured and gated (D5).
> 6. **v3:** the four coarse phases were split into **15 milestones** with separate files. Scanner characterization (old Phase 0 §0.5) is now **M11**, runs in parallel, and blocks only the scanner decomposition milestones. The standards gate (M10) is introduced **before** the scanner work.

---

## Approved Decisions (signed off — binding for all milestones)

| ID | Decision | Choice | Where it applies |
| :-: | :--- | :--- | :--- |
| **D1** | Canonical severity semantics | **Option C — normalize once, then count on a fixed enum; when legacy counters disagree, count the finding (security-first).** Fallback to option D (keep both behaviors, log as known issue) is allowed *only* if the M03 diff table shows the delta is too large to review safely. | M03, M05, M06, M07; T1.0.*, T1.2.9 |
| **D2** | `scanners` type aliases | **Option A — keep aliases permanently.** New code references `models.X` directly. No mass rename. Revisit only after the last milestone (M14), when the codebase is quiet. | M04; T1.1.6, T1.1.10, T1.1.11 |
| **D3** | SARIF rule IDs | **Option B — frozen, with a changelog-gated change policy.** Refactor commits (all milestones) change **zero** rule IDs/names. Any later change is its own commit with an explicit changelog entry. | M05, M06, M07; T1.3.6, R6 |
| **D4** | Docker lab E2E execution | **Option C — hybrid.** Golden/unit/differential tests run on every push (no Docker). The lab E2E is a single scripted command run manually at the end of the milestones listed in the D4 spec; additionally nightly **if** CI exists (it does — see Decisions Record). | M02, Verification step 6; T0.7.5–T0.7.7 |
| **D5** | Performance budget | **Option A — ≤ +10% time and allocs on report generation only** (text, SARIF, JSON, summary, normalization), compared on **medians of repeated runs**. Total scan wall time must stay within noise (≈ ±5%). | M02, M05, M06, M07, M09; Verification step 5; R18 |

### D1 specification (what "normalize once" means)
- **One function** converts any scanner `RiskLevel` string into the enum `CRITICAL / HIGH / MEDIUM / LOW / INFO / UNKNOWN`. It lives in `models/` (pure, no imports).
- **Matching rule:** trim + upper-case; match the **leading whole-word token** against the enum (so `"HIGH (confirmed)"` → HIGH, `"high"` → HIGH, `"HIGHLY"` → UNKNOWN). Strings whose leading token is not a severity are listed in the M03 diff table for an explicit per-case decision rather than guessed.
- **Bool-based sections** (`IsDangerous`, `HasLDPreload`, `NoPassword`, …) each get **one explicit documented rule** mapping to a severity.
- **Disagreement & FP-preservation rule:**
  - Where one legacy counter **omitted an entire section or valid risk branch** (`DockerSockets` and `TmpfilesD` missing in `cmd/report.go:countFindingsBySeverity`; `IsWorldWritable` missing in `PrintSummary`'s `FilePermissions`; `RiskLevel` fallthrough missing in `PrintSummary`'s `SudoPrivileges`), the canonical counter **counts the finding** (security-first).
  - Where `PrintSummary` lacked an `IsDangerous` guard (`Writeable`, `KernelConfig`, `SudoTokens`) or ignored per-CVE `PatchStatus == "likely_patched"` / `sub.IsCritical` (`Vulnerabilities`), the canonical counter **preserves `countFindingsBySeverity`'s `IsDangerous` and `PatchStatus` guards** so backported patches and non-dangerous advisory items do not cause false-positive failures in `--fail-on` CI gates.
  - Callers synchronize `report.AuditMode = report.AuditMode || (core.Config.Mode == core.ModeAudit)` before invoking `models` counting so `models/` never needs to import `core`.
- `UNKNOWN` is never counted in CRITICAL/HIGH/MEDIUM, but T1.0.* asserts that no fixture finding in a risk-bearing section ends up UNKNOWN unintentionally.
- **Sign-off gate:** the M03 diff table is reviewed and approved by the owner **before** the M03 behavior-change commit lands.

### D2 specification
- Aliases are the permanent form: `type X = models.X` in `scanners/`.
- Rule for new code: reference `models.X` directly (enforced by review checklist; optionally by a gate check that new files in `core/`, `cmd/` do not reference `scanners.*Result`).
- Guard test: no methods may be declared on result types in `scanners/` (T1.1.6).

### D3 specification
- `core/sarif.go` currently serializes **19 of the 57 `ScanReport` sections** (and computes `invocations[0].properties` severity counts over those 19 sections only). During this refactor, M05 descriptors carry an optional `SARIFRule *SARIFRuleMeta` (`nil` for the other 38 sections) so the emitted SARIF sections, rule catalog, and invocation properties remain **100% byte-identical**.
- A snapshot of the full ordered list of `ruleId` + `name` pairs is committed (T1.3.6).
- During this refactor the snapshot must be **byte-identical** across all commits.
- Post-refactor change policy (including opting any of the other 38 sections into SARIF): dedicated commit + CHANGELOG line `SARIF rule <old> → <new>` + release note.

### D4 specification
- **Tier 1 (every push, no Docker):** golden JSON/SARIF/text, differential tests, registry/chain snapshots, completeness meta-tests, `-race`.
- **Tier 2 (scripted lab E2E):** one command runs root + non-root scans in the lab and diffs normalized output against the T0.7 baseline. Mandatory at the end of **M06, M07, M08, M09, M14**, and before merging any milestone that touches generators or scanners.
- **Tier 3 (nightly):** only if CI exists; same command as Tier 2.

### D5 specification
- Benchmarks (T0.6.2/T0.6.3) run with repeated iterations; compare **medians**; a single noisy outlier does not fail the gate, but two consecutive runs over budget do.
- Scan wall time (T0.6.4) uses 3 runs, median, tolerance ≈ ±5% (I/O dominated; this is a sanity check, not a micro-gate).
- Over-budget result requires either a fix or a written justification accepted by the owner.

---

## Verified Facts (checked against the code)

| # | Fact | Consequence for the plan |
| :-: | :--- | :--- |
| F1 | `models/report.go` (67 lines) is the only `models/` file importing `scanners`; **no** `scanners/*.go` imports `models` or `core`. | Moving structs to `models/` + aliases in `scanners/` creates **no import cycle**. |
| F2 | 56 top-level `*Result`/`VersionInfo` structs in `scanners/` + 1 nested `KernelVulnerability` struct on `VersionInfo.Vulnerabilities` (**57 structs total**), none has methods. | All 57 structs move to `models/` with `type X = models.X` aliases in `scanners/`. Guard test (T1.1.6) prevents methods in `scanners/`. |
| F3 | `ScanReport` carries 61 `json:"…"` tags, mostly `omitempty`; `PtraceScope` is a **pointer**. | JSON stability depends on tags + omitempty + nil-pointer behavior surviving the move. |
| F4 | `countFindingsBySeverity` (`cmd/report.go`, called by `EvaluatePolicyGate` for `--fail-on`) and `PrintSummary` (`core/reporting.go`) diverge in 5 ways: (1) `DockerSockets` & `TmpfilesD` are **missing** in `countFindingsBySeverity`; (2) `Vulnerabilities` counts per-CVE with `PatchStatus == "likely_patched"` / `IsCritical` in `cmd` vs per-software without `PatchStatus` in `core`; (3) `Writeable`, `KernelConfig`, `SudoTokens` check `IsDangerous` in `cmd` but not `core`; (4) `FilePermissions` checks `IsWorldWritable \|\| CanWrite` in `cmd` vs `CanWrite` in `core`; (5) `SudoPrivileges` has a `RiskLevel` fallthrough in `cmd` only. Additionally, `core/sarif.go` maintains a 3rd counter over its 19 emitted sections. | The two counters **already disagree** (and `--fail-on` currently misses `DockerSockets` and `TmpfilesD`). Unifying them is an explicit behavior change handled in **M03**. |
| F5 | 38 scanner files have no `_test.go`: `auditd cloud_meta common container cron_dirs cronjobs elf_rpath env_file filepermissions fileperms_exploit groups history ld_nss logrotate modprobe mounts network nfs packages pam path_hijack polkit proc_env processes secrets sessions sockets ssh_keys subuid sudo sysctl systemd_overrides udev venv_wrap writeable xauthority`. | Most Batch A/B/C targets are **untested**. Refactoring them blind is the #1 risk. |
| F6 | `ModuleDescriptor{Name, Aliases, Phase, NeedsIO, Run}` already exists in `cmd/dispatch.go`. | M08 is mostly a mechanical move; the risk is in captured variables, ordering, `ctx.Out` live console output, and `NeedsIO` flags — not in the descriptor design. |
| F7 | `cmd/` and `core/` have only 5 report-related test files (`sarif_test`, `reporting_test`, `graph_test`, `intelligence_test`, `report_test`). No text-report golden or per-module `ctx.Out` golden. | Text and live console output are effectively unprotected today. |
| F8 | Recent history: #113 (long-line tolerant scanning via `linescan.go`, 31 scanners), #114 (atomic per-module output buffering), #115 (POSIX DAC evaluation order). Next CHANGELOG number: **#116**. | Refactors must not regress these: line-length handling, buffered output atomicity, DAC logic. Each gets an explicit regression scenario. |
| F9 | `scripts/enforce_standards.go` has only `main` (132L), `checkGoMod`, `isAllowedImport`; it is `package main` run via `go run`. | The gate's own logic is untested; a buggy gate gives false confidence. Gate gets its own fixture tests (T3.2.x). |

---

## Pain-Point Register (what can go wrong, and where it is handled)

| ID | Pain point | Likelihood | Impact | Mitigation | Verified by |
| :-: | :--- | :-: | :-: | :--- | :--- |
| R1 | Silent text/SARIF/JSON/console drift (column layout, emoji, ordering, truncation, conditional fields) | High | High | M00–M01 golden outputs (including per-module `ctx.Out` stream T0.2.9) + differential tests; strangler per-section migration (M06, M07) | T0.2.*, T1.3.* |
| R2 | Severity counter semantics change on unification (F4) | **Certain** if naive | High | Explicit reconciliation milestone M03, isolated commit, own changelog entry | T1.0.* |
| R3 | `map[string]string` field order is random → flapping output | High | Med | `Fields` becomes an **ordered** list of key/value pairs, never a map | T1.2.3 |
| R4 | `NormalizedFinding` is lossy; tempting to push chains/graph onto it | Med | High | Contract is **reporting-only**. Chains and graph stay on typed structs | T1.2.7, T2.2.* |
| R5 | `NormalizedFindings()` becomes a new 57-way central switch (shotgun surgery relocated) | High | Med | Self-registering section descriptors; completeness test fails when a `ScanReport` field is not wired | T0.4.*, T1.2.5 |
| R6 | SARIF rule IDs/names or 19-section scope change → breaks CI consumers/dashboards | Med | High | **D3:** IDs and 19-section SARIF scope frozen during refactor; byte-identical rule-ID snapshot; later changes only via dedicated commit + changelog line | T1.3.6 |
| R7 | Alias pitfalls: `%T`/reflection output, nested `KernelVulnerability` not moved, methods added later | Low-Med | Med | **D2:** aliases permanent for all 57 structs; grep guard + compile-time identity test; new code uses `models.X` | T1.1.* |
| R8 | Registry order/alias/Phase/`NeedsIO` drift after splitting `BuildModuleRegistry` | Med | High | Registry snapshot test (name, aliases, phase, NeedsIO, order) | T2.1.* |
| R9 | Closure-captured shared state lost when extracting runners; data races between concurrent modules | Med | High | Explicit `DispatchContext` passing; `-race -count=20`; per-module empty-input run | T2.1.5–T2.1.8 |
| R10 | Inline CLI printing (`ctx.Out`) inside runners drifts from baseline or #114 atomic buffering | Med | Med | Per-module `ctx.Out` golden (T0.2.9 / T2.1.4) + output-atomicity test with concurrent modules | T0.2.9, T2.1.4, T2.1.9 |
| R11 | Chain ordering becomes non-deterministic after splitting engine into funcs | Med | High | Determinism test (N runs identical); explicit stable sort at one choke point | T2.2.* |
| R12 | `enrichTriggerAndMitre` → map loses first-match/precedence semantics | High | High | Use **ordered rule list**, never a map; differential test vs legacy | T2.2.8 |
| R13 | Scanner refactors silently reduce detection (dropped `continue`/condition) — builds & vet stay green | High | **Critical** | Characterization tests first; positive + negative test per scanner; result-level golden | T3.1.* |
| R14 | Scanners read absolute system paths (`/proc`, `/etc`) → untestable without seams | High | High | Extract **pure parsers** (take `io.Reader`/string) first; test those; wire last | T3.0.* |
| R15 | "80-line" compliance via meaningless splits (`partA`, `partB`) | Med | Low | Review rule: each helper has a single nameable responsibility | review checklist |
| R16 | Length gate enabled before codebase is clean → red CI forever, then disabled | High | Med | Baseline allowlist that only shrinks; gate has its own tests | T3.2.* |
| R17 | Gate ambiguity: closures, methods, generics, test files, line-counting method | Med | Med | Gate spec defined up-front (M10) | T3.2.* |
| R18 | Perf regression from per-finding allocation on huge result sets (SUID, file perms, secrets) | Med | Med | **D5:** benchmark baseline, ≤ +10% time/allocs on report generation (medians of repeated runs); pre-size slices | T0.6.*, T1.2.8 |
| R19 | ANSI escape (CWE-150) sanitization or `0600` report perms lost when output paths are rewritten | Med | High | Single sanitization choke point; perms test | T1.3.8, T1.3.9 |
| R20 | Unprivileged-user degradation (non-root, no `/proc` access) regresses | Med | Med | Run scan fixtures as non-root in Docker lab | T0.7.*, T3.1.* |
| R21 | Plan count/scoping inconsistencies cause missed functions | Low | Low | Machine-generated function inventory (T0.6.1) is the source of truth, not hand-written counts | T0.6.1 |
| R22 | Big-bang commits make bisecting impossible | High | High | One sub-part = one commit; one milestone = one revertable merge; revert rule below | process |
| R23 | Documentation drift between the master plan and 15 milestone files | Med | Low | Master wins on conflict; test IDs live in exactly one file (index in `docs/refactor/README.md`); status column updated at each milestone exit | review checklist |

---

## Operating Principles

1. **Characterize before you change.** No function is refactored until a test pins its current behavior (positive trigger + negative boundary, per the QA skill).
2. **Behavior-preserving and behavior-changing commits never mix.** The only planned behavior change is M03, in its own commit.
3. **Strangler, not big-bang.** New path and legacy path coexist; each section/chain/module migrates individually; legacy deleted only at the end of the milestone after a differential run over the whole corpus.
4. **Typed data stays typed** for chains and graph. `NormalizedFinding` is a *reporting* view only.
5. **Deterministic output.** Anything that reaches JSON/SARIF/text/graph/chains has a defined order.
6. **stdlib only** (zero third-party deps): property tests use `testing/quick` or a seeded `math/rand` generator over reflection — no external libs.
7. **Separation of tests from host**: tests never read the developer's real `/etc`; they use `t.TempDir()`, `RootPath`, or the Docker lab (`Dockerfile.lab`, `docker-compose.lab.yml`).
8. **Decisions D1–D5 are binding.** Deviating from one requires updating the *Approved Decisions* section first (with rationale), not silently in a commit.
9. **Security-first, FP-safe counting (D1).** Missing sections (`DockerSockets`, `TmpfilesD`) and missing risk branches (`IsWorldWritable`, sudo `RiskLevel`) are added; existing `IsDangerous` and `PatchStatus == "likely_patched"` FP guards are preserved.
10. **Frozen external contract (D3).** SARIF rule IDs/names, the 19-section SARIF emission set, and JSON field names/tags are external contracts during this refactor; they change in zero commits.

### Commit / rollback protocol
- Branch `refactor/MNN-<slug>` per milestone; **one sub-part per commit**; each commit passes all gates (see §Verification). Merge only at milestone boundaries.
- If a gate fails and the cause is not found within one sitting → `git revert` that commit; do not stack fixes on a red commit.
- CHANGELOG: **one entry per sub-part commit** (next sequential number after the current top entry — `#115` at the time of writing, so the first is `#116`), matching the repo rule "every implementation commit". If running parallel branches (`Track R`, `Track O`, `Track S`), assign final sequential `#NNN` numbers on rebase/merge to `main` to avoid cross-branch number collisions.
- `graphify update .` after each commit (never commit `graphify-out/`).
- **3.8 High Mode Flash Subagents & Continuous Execution:** Sub-parts are executed using **3.8 High Mode Flash subagent workers** (`invoke_subagent` with `Model: "flash"` and explicit 3.8 High Mode prompt directives). When a sub-part finishes with `refactor.py gate` and all tests passing with zero errors, the agent MUST keep going to the next sub-part continuously until all tokens are used (only stopping on gate failure or required user approval).
- **Multi-Worker Task Partitioning & Conflict-Free Orchestration:**
  - *Parallel Fan-Out:* For independent sub-tasks touching strictly disjoint files/packages, spawn multiple 3.8 High Mode Flash workers in parallel with explicit `ALLOWED_FILES` and `DO_NOT_TOUCH` boundaries.
  - *Zero Interference:* Two concurrent workers MUST NEVER edit the same file, shared test helpers, `CHANGELOG.md`, `STATE.json`, or run `git commit` / `graphify update .` concurrently.
  - *Sequential Dependency Ordering:* If subtasks share symbols or files, execute them in sequential waves (Wave 1 → verify → Wave 2).
  - *Main-Thread Serialization:* Full gate verification, changelog updates, and git commits are serialized exclusively by the main orchestrator.

---

## Milestone Map (replaces the old Phase 0–3 sections)

> [!IMPORTANT]
> The refactor is delivered as **15 milestones (M00–M14)**, each independently mergeable, each leaving `main` green and shippable.
> Detailed scope, pain points, **test plans**, entry/exit criteria, rollback and commit plans live in one file per milestone under [`docs/refactor/`](docs/refactor/README.md).
> This master file holds the decisions (D1–D5), verified facts, risk register, principles, and the map. **If a milestone file and this file disagree, this file wins** (fix the milestone file).

### Why milestones instead of 4 phases
- Old Phase 0 was too big, and most of it (scanner characterization) only blocks the scanner work, not the reporting/orchestration work.
- Old Phase 1.3 was a big bang in disguise; it is now two milestones with a strangler migration.
- Old Phase 3 had ~38 function refactors and no checkpoints; it is now three batches with a gate introduced **before** them.
- Test plans are now **milestone-scoped**: each file lists only the tests relevant to that change, split into new tests, regression tests and gates.

### Milestones

| M | Title | Old plan ref | Depends on | Size | Behavior change | Status | File |
| :-: | :-- | :-- | :-- | :-: | :-: | :-: | :-- |
| M00 | Test harness (fixture, normalizer, golden helper) | Phase 0 §0.1 | — | S | none | ☑ | [M00](docs/refactor/M00-test-harness.md) |
| M01 | Reporting goldens, snapshots, completeness meta-tests | Phase 0 §0.2–0.4 | M00 | M | none | ☑ | [M01](docs/refactor/M01-reporting-goldens.md) |
| M02 | Baselines, benchmarks, scripted lab E2E, CI tiers | Phase 0 §0.6–0.7 | M00 | M | none | ☑ | [M02](docs/refactor/M02-baselines-and-lab.md) |
| M03 | Severity counter reconciliation (**D1**) | Phase 1 §1.0 | M01 | S | **YES (only one)** | ☑ | [M03](docs/refactor/M03-severity-reconciliation.md) |
| M04 | Move result types to `models/` + permanent aliases (**D2**) | Phase 1 §1.1 | M01, M03 | M | none | ☑ | [M04](docs/refactor/M04-models-move.md) |
| M05 | Reporting contract + self-registering section registry | Phase 1 §1.2 | M04 | M | none | ☑ | [M05](docs/refactor/M05-reporting-contract.md) |
| M06 | Strangler I: severity counts + SARIF (**D3**) | Phase 1 §1.3 (1–2) | M05, M02 | M | none | ☑ | [M06](docs/refactor/M06-counts-and-sarif-migration.md) |
| M07 | Strangler II: text report + legacy deletion | Phase 1 §1.3 (3–4) | M06 | L | none | ☑ | [M07](docs/refactor/M07-text-report-migration.md) |
| M08 | `cmd/` registry split + `Execute` | Phase 2 §2.1 | M01, M02 | M | none | ☑ | [M08](docs/refactor/M08-cmd-registry-split.md) |
| M09 | Engine, chains, graph decomposition | Phase 2 §2.2 | M01, M02 | L | none | ☑ | [M09](docs/refactor/M09-engine-chains-graph.md) |
| M10 | AST standards gate with baseline allowlist (introduced **early**) | Phase 3 §3.2 | M02 | S | CI stricter | ☑ | [M10](docs/refactor/M10-standards-gate.md) |
| M11 | Scanner characterization tests (Wave 1, Wave 2) | Phase 0 §0.5 | M00 | L (parallel) | none | ☑ | [M11](docs/refactor/M11-scanner-characterization.md) |
| M12 | Scanner decomposition Batch C + shared Phase 3 method | Phase 3 §3.0–3.1 C | M10, M11 | M | none | ☑ | [M12](docs/refactor/M12-scanners-batch-c.md) |
| M13 | Scanner decomposition Batch B | Phase 3 §3.1 B | M12 | M | none | ☑ | [M13](docs/refactor/M13-scanners-batch-b.md) |
| M14 | Scanner decomposition Batch A + strict (empty-baseline) gate | Phase 3 §3.1 A | M13 | M | none | ☐ | [M14](docs/refactor/M14-scanners-batch-a.md) |

Status legend: ☐ not started · ◐ in progress · ☑ done (record the merge commit/tag next to it).

### Dependency graph

```mermaid
flowchart LR
    M00["M00 Harness"] --> M01["M01 Goldens"]
    M00 --> M02["M02 Baselines + Lab"]
    M00 --> M11["M11 Scanner characterization (parallel)"]
    M01 --> M03["M03 Severity (behavior change)"]
    M03 --> M04["M04 models move"]
    M01 --> M04
    M04 --> M05["M05 Contract + registry"]
    M05 --> M06["M06 Counts + SARIF"]
    M02 --> M06
    M06 --> M07["M07 Text report + delete legacy"]
    M01 --> M08["M08 cmd registry split"]
    M02 --> M08
    M01 --> M09["M09 Engine + chains + graph"]
    M02 --> M09
    M02 --> M10["M10 Gate + baseline"]
    M10 --> M12["M12 Batch C"]
    M11 --> M12
    M12 --> M13["M13 Batch B"]
    M13 --> M14["M14 Batch A + strict gate"]
    M07 -.->|"all tracks done"| M14
    M08 -.->|"all tracks done"| M14
    M09 -.->|"all tracks done"| M14
```

### Parallel tracks (what can proceed independently)
- **Track R (reporting):** M03 → M04 → M05 → M06 → M07
- **Track O (orchestration):** M08, M09 (need only M01 + M02)
- **Track S (scanners):** M10 → (M11 in parallel from M00) → M12 → M13 → M14
- M14's strict gate (empty baseline, T3.2.15) additionally requires Tracks R and O to be complete, because it asserts **zero functions > 80 lines repo-wide**.

### Milestone rules
1. **Size cap:** ~10 commits and one reviewable theme per milestone; if it grows, split it again.
2. **Entry criteria:** previous milestones' goldens/snapshots green, CI green, dependencies met.
3. **Own test plan:** only that milestone's IDs, split into *New*, *Regression*, *Gates*.
4. **Exit criteria:** all gates green, CHANGELOG entry (next sequential `#NNN`), Pre-Change Report done, `graphify update .` run.
5. **Rollback point:** each milestone merges as one unit (tag or merge commit) that can be `git revert`ed cleanly.
6. **Behavior-change isolation:** only **M03** changes behavior. In every other milestone, goldens (JSON, SARIF, text, counts, chains, graph) stay byte-identical.
7. **Merge only at milestone boundaries.** Branch `refactor/MNN-<slug>`; one sub-part per commit inside.
8. **Skills pass before merge** of M07, M09, M14: `architecture-review`, `security-review`, `optimization-review`, `qa-review` (via `audit-orchestrator`).
9. **D4 Tier 2 (scripted lab E2E)** is mandatory at the end of: **M06, M07, M08, M09, M14**, and before any milestone merge that touches generators or scanners.

### Old Phase exit criteria → where they went
| Old exit criteria | Now |
| :-- | :-- |
| Phase 0 exit (all T0.* green, goldens reviewed, `-race -count=5`, baselines in changelog) | Split across **M00, M01, M02** exit criteria; **M11** has its own per-scanner criteria and does **not** block Phase 1/2 work |
| Phase 1 exit (benchmarks within thresholds, `models` import-clean, E2E diff clean except M03 delta) | **M07** exit criteria |
| Phase 2 exit (zero functions > 80 lines in `cmd/` and `core/`) | **M08** and **M09** exit criteria |
| Phase 3 exit (baseline empty, zero functions > 80 lines repo-wide) | **M14** exit criteria |

### Test ID → milestone map
Test IDs are stable and **defined** in exactly one milestone file (others may re-run them as regressions); see [`docs/refactor/README.md`](docs/refactor/README.md) for the table.

---

## Root-Cause Diagnosis (unchanged facts from v1)

### 1. Why Changing One Scanner Breaks Everything ("8-File Shotgun Surgery")
Adding or modifying a scanner requires lockstep edits across **8 files in 4 packages**:

```mermaid
flowchart TD
    S["1. scanners/foo.go (Define FooResult + ScanFoo)"] --> M["2. models/report.go (Imports scanners! Adds Foo []scanners.FooResult)"]
    M --> D["3. cmd/dispatch.go (1,798-line BuildModuleRegistry closure + inline CLI printing)"]
    M --> R["4. cmd/report.go (700-line GenerateTextReport + 284-line countFindingsBySeverity)"]
    M --> P["5. core/reporting.go (316-line PrintSummary severity switch)"]
    M --> SA["6. core/sarif.go (318-line GenerateSARIFReport manual struct mapping)"]
    M --> G["7. core/graph.go (715-line BuildIntelligenceGraph manual node/edge ingestion)"]
    M --> I["8. core/intelligence.go (2,191-line monolith with 52 AttackChains)"]
```

> [!WARNING]
> **Architectural violation in `models/report.go`:** `models` imports `talaria/scanners` to reference 56 concrete `*Result` structs. This inverts the required hierarchy (`cmd -> scanners/core -> models`) and forces `models`, `core`, and `cmd` to recompile whenever any scanner changes.

### 2. Oversized Functions (> 80 lines)
The authoritative list is the **machine-generated inventory (T0.6.1)**. Hand-counted figures from the original analysis, for orientation only:

| Rank | Function | File | Lines |
| :--- | :--- | :--- | ---: |
| 1 | `BuildModuleRegistry` | `cmd/dispatch.go` | 1,798 |
| 2 | `BuildIntelligenceGraph` | `core/graph.go` | 715 |
| 3 | `GenerateTextReport` | `cmd/report.go` | 700 |
| 4 | `GenerateSARIFReport` | `core/sarif.go` | 318 |
| 5 | `PrintSummary` | `core/reporting.go` | 316 |
| 6 | `countFindingsBySeverity` | `cmd/report.go` | 284 |
| 7 | `RunIntelligenceEngine` | `core/intelligence.go` | 230 |
| 8–38 | 31 functions (83–190 lines) | `scanners/`, `core/`, `cmd/cmd.go`, `internal/walkpool`, `scripts/` | 83–190 |

---

## Verification & Safety Protocol (after EVERY sub-part commit; each milestone file lists its specific gates)
1. **Compile & vet:** `/usr/local/go/bin/go build ./... && /usr/local/go/bin/go vet ./...`
2. **Tests with race detector:** `/usr/local/go/bin/go test -race ./...` (and `-count=20` on concurrency-touching packages)
3. **Golden/differential suite:** all `T0.2.*`, `T0.3.*`, `T0.4.*` must be unchanged; any golden edit needs a written justification in the commit message.
4. **Standards gate:** `/usr/local/go/bin/go run scripts/enforce_standards.go`
5. **Benchmarks vs baseline (M05, M06, M07, M09) — D5:** report generation ≤ +10% time/allocs, compared on medians of repeated runs; scan wall time within ≈ ±5%.
6. **E2E lab snapshot — D4 Tier 2 (scripted command):** run at the end of **M06, M07, M08, M09, M14** and before any milestone merge that touches generators or scanners; normalized diff vs T0.7 baseline. Tier 1 (goldens, differential, snapshots, `-race`) runs on every push without Docker; Tier 3 nightly (CI exists).
7. **Graphify:** `~/.local/bin/graphify update .`
8. **Changelog:** new entry per sub-part (`#116+`), newest first; impact emoji per project guide.
9. **Pre-Change Report** (5 metrics) before each sub-part.
10. **Skills pass before merge of M07, M09 and M14:** `architecture-review`, `security-review`, `optimization-review`, `qa-review` (via `audit-orchestrator`).
11. **Milestone bookkeeping at exit:** update the Status column in the Milestone Map, tick the milestone's exit criteria, and record the merge commit/tag.
12. **Continuous Execution Loop:** Sub-parts are executed using **3.8 High Mode Flash subagent workers** (`Model: "flash"`). If `refactor.py gate` and all tests pass with zero errors, keep going to the next sub-part continuously until all tokens are used.

---

> [!TIP]
> Enable the standards gate (M10) **before the scanner work with a baseline**, not at the end, so no new oversized functions appear while the old ones are being fixed. Doing Batch C → B → A (M12 → M13 → M14, smallest first) also builds the characterization-test habit on low-risk functions before touching the 190-line ones. M11 (characterization) can start right after M00 and run in parallel with the reporting track.

## Decisions Record (resolved)
All five previously open questions are resolved — see **Approved Decisions (D1–D5)** near the top of this document.

| # | Question | Resolution |
| :-: | :--- | :--- |
| 1 | Canonical severity semantics | **D1 — normalize once → enum; count on disagreement.** Remaining owner action: **approve the M03 diff table** before the M03 behavior-change commit (it needs the full 57-section diff, which M01/M03 produce). |
| 2 | Type aliases | **D2 — permanent.** |
| 3 | SARIF rule IDs | **D3 — frozen, changelog-gated change policy.** |
| 4 | Lab E2E | **D4 — hybrid (Tier 1 every push, Tier 2 scripted at checkpoints, Tier 3 nightly if CI exists).** |
| 5 | Perf budget | **D5 — ≤ +10% on report generation, medians; scan time ≈ ±5%.** |

### Verified: CI exists
- GitHub Actions is already present (`.github/workflows/ci.yml`, `security.yml`, `release.yml`). `ci.yml` and `security.yml` already run `go run scripts/enforce_standards.go`, `go vet ./...` and `go test -count=1 -race ./...`.
- Consequences: **D4 Tier 1** runs automatically on every push with no extra work (new golden/differential tests are picked up by the existing `go test -race ./...` step). **D4 Tier 3** (nightly lab E2E) is wired in `.github/workflows/lab-e2e-nightly.yml` (03:00 UTC schedule + `workflow_dispatch`) invoking `./scripts/lab_e2e.sh`.
- **Caution (T3.2.x):** the gate in `scripts/enforce_standards.go` is already wired into CI, so adding the new length/package gates must use the baseline allowlist from day one, otherwise CI turns red immediately.
- Verified in M02 (`T0.7.7`): Tier 1 tests run without Docker (`TestLabE2EDockerSuite` is gated behind `TALARIA_LAB_E2E=1`).
