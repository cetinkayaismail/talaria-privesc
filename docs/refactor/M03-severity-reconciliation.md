# M03 — Severity Counter Reconciliation (the ONLY behavior-changing milestone)

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M01 |
| Blocks | M04 (and everything after) |
| Size | small code, **high review weight** |
| Behavior change | **YES** — isolated, labeled, changelogged |
| Decisions | **D1** (normalize once → enum; count on disagreement) |
| Old plan ref | Phase 1 §1.0 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): D1 spec, Fact F4, risk R2.
- `cmd/report.go:countFindingsBySeverity` and `core/reporting.go:PrintSummary` (read both completely).
- M01 legacy-counter goldens (two separate files).

## Why first
Every later step depends on a single definition of "what counts as CRITICAL/HIGH/MEDIUM".

## Pain points
F4 verified divergences between `cmd/report.go:countFindingsBySeverity` (called by `EvaluatePolicyGate` for `--fail-on`) and `core/reporting.go:PrintSummary`:
1. `DockerSockets` & `TmpfilesD` are **completely missing** in `countFindingsBySeverity` (bypassing `--fail-on`).
2. `Vulnerabilities` counts per-CVE with `PatchStatus == "likely_patched"` (downgraded to MEDIUM) and `sub.IsCritical` in `cmd`, vs once per `VersionInfo` as CRITICAL without `PatchStatus` in `core`.
3. `Writeable`, `KernelConfig`, `SudoTokens` gate on `IsDangerous` in `cmd` but not `core`.
4. `FilePermissions` checks `IsWorldWritable || CanWrite` in `cmd` vs `CanWrite` in `core`; `SudoPrivileges` has a `RiskLevel` fallthrough in `cmd` only.
5. `PrintSummary` checks `core.Config.Mode == ModeAudit || report.AuditMode`; callers must sync `report.AuditMode` before invoking `models` counting.

## Scope / Plan
1. Produce a **diff table**, section by section, of both implementations (committed under `docs/` or in the changelog entry).
2. Apply **D1**: one `NormalizeSeverity` (leading whole-word token → enum); add the missing `DockerSockets`/`TmpfilesD` sections and `IsWorldWritable`/sudo `RiskLevel` branches; **preserve `IsDangerous` guards** (`Writeable`, `KernelConfig`, `SudoTokens`) and per-CVE `PatchStatus == "likely_patched"` / `sub.IsCritical` logic (`Vulnerabilities`) so `--fail-on` does not suffer false-positive inflation. Sync `report.AuditMode` with `core.Config.Mode == core.ModeAudit`.
3. **Owner sign-off on the diff table before the commit lands** (D1 sign-off gate).
4. Land it as a single commit labeled *behavior change*, with its own CHANGELOG entry listing every count that changes, and updated goldens (T0.2.4 goldens collapse to one).
5. **Fallback (D1):** if the diff table shows a delta too large to review safely, split into a behavior-neutral extraction (both counters preserved side by side) and a later, smaller reconciliation; the rest of the refactor proceeds on the neutral extraction.

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.0.1 | Per-section table-driven test: each section × {critical, high, medium, low, info, lowercase, empty, `"HIGH (confirmed)"`, unknown} | Matches the documented canonical rule |
| T1.0.2 | Fixture counts: `EvaluatePolicyGate` (`cmd`) count == `PrintSummary` (`core`) count | Equal (previously differed on 8+ sections) |
| T1.0.3 | `DockerSockets`, `TmpfilesD`, `Vulnerabilities` (`likely_patched` vs unpatched, `AuditMode`), `Writeable`/`KernelConfig`/`SudoTokens` (`IsDangerous: false` vs `true`), `FilePermissions` (`IsWorldWritable`), sudo combos | Canonical results documented & verified |
| T1.0.4 | Differential test: old two implementations vs new on 1,000 seeded random reports; list every disagreement | Disagreements == exactly the documented delta set; nothing else |
| T1.0.5 | Sections with no severity concept (informational) | Never counted, consistently |
| T1.0.6 | `NormalizeSeverity` table: `"HIGH"`, `"high"`, `" High "`, `"HIGH (confirmed)"`, `"HIGHLY"`, `"NOT HIGH"`, `"Critical – exploitable"`, `""`, `"n/a"` | Documented enum result for each; `"HIGHLY"` → UNKNOWN |
| T1.0.7 | **D1 Disagreement & FP-guard rule:** omitted sections (`DockerSockets`, `TmpfilesD`) and branches (`IsWorldWritable`, sudo fallthrough) are counted; `IsDangerous: false` and `PatchStatus: "likely_patched"` FP guards are preserved | Verified per section |
| T1.0.8 | No fixture finding in a risk-bearing section normalizes to UNKNOWN unintentionally | Pass; any UNKNOWN is on an explicit allowlist |
| T1.0.9 | Diff-table completeness: every `ScanReport` section appears in the table with both legacy rules and the canonical rule | Pass (reflection over `ScanReport`) |
| T1.0.10 | Changelog entry lists every section whose count changed vs. each legacy counter | Manual review checklist item; matches T1.0.4 delta set |

### Regression tests
- All M00–M02 tests green, **except** the intentionally changed counter goldens (documented in the commit message).
- JSON, SARIF and text goldens for non-count content stay byte-identical.

### Gates
- Build, vet, `-race`, standards gate. Owner sign-off recorded.

## Entry criteria
- M01 exit criteria met; the diff table drafted and **approved by the owner**.

## Exit criteria
- [x] T1.0.1–T1.0.10 green; one summary function replaces both legacy implementations' *semantics* (legacy code may still exist, to be deleted in M06/M07).
- [x] Changelog entry (behavior change) lists every changed count.

## Rollback
- Single commit → `git revert` restores both legacy semantics and old goldens.

## Commit plan
1. Diff table document (no code behavior change).
2. `NormalizeSeverity` + its table tests (unused yet).
3. **Behavior-change commit:** switch counting to the canonical rule; update goldens.
