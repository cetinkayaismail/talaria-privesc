# M06 — Strangler Migration I: Severity Counts & SARIF

| Field | Value |
| :-- | :-- |
| Status | done (10d6907) |
| Depends on | M05, M02 |
| Blocks | M07 |
| Size | medium |
| Behavior change | **none** (counts already reconciled in M03) |
| Decisions | D1, D3 (rule IDs frozen), D5 |
| Old plan ref | Phase 1 §1.3 steps 1–2 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): D3/D5 specs, risks R1/R6/R18/R19.
- M05 registry; `core/sarif.go`; M01 SARIF golden + rule-ID snapshot source.

## Scope
**Order within this milestone (one section at a time per generator):**
1. Severity counting → single `CountBySeverity` (syncing `report.AuditMode` with `core.Config.Mode == core.ModeAudit`); delete legacy counters at the end of this step (after the differential run).
2. SARIF generation → registry-driven over sections with `SARIFRule != nil` (the 19 legacy SARIF sections per D3); `invocations[0].properties` severity counts stay scoped to emitted SARIF results so output is byte-identical; legacy kept test-only until deletion.

## Pain points
SARIF rule/artifact mapping; preserving the exact 19-section SARIF scope and invocation property counts (D3); large-report performance; ANSI/sanitization and file permission choke points (R19) — sanitization may land here or in M07, but **must exist at exactly one output boundary**.

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.3.4a | Differential test: legacy vs new counts **and** SARIF on 1,000 seeded random reports | Identical (legacy kept test-only until deletion) |
| T1.3.5 | SARIF: `ruleId` set, rule `name`, level mapping (severity→level), `locations` per finding | Equal to baseline |
| T1.3.6 | **Rule-ID snapshot (D3)**: complete ordered list of rule IDs + names | **Byte-identical in every refactor commit**; post-refactor changes only via dedicated commit + changelog line |
| T1.3.7 | SARIF with 0 findings, 1 finding, 50k findings | Valid, no panic, within perf budget |
| T1.3.13a | **D5:** report-generation benchmark after each migrated generator (counts, SARIF) | ≤ +10% time/allocs vs baseline (medians) |
| T1.3.11a | Line-length of the new counting/SARIF functions | ≤ 80 lines each (gate) |

### Regression tests (after **each** migrated section)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.3.2 | Full SARIF golden | Byte-identical |
| T1.3.10 | JSON output unchanged | Byte-identical to T0.2.1 |
| — | Counts golden (post-M03) | Unchanged |

### Gates
- Build, vet, `-race`, standards gate, benchmark gate (D5).

## Entry criteria
- M05 exit criteria met; M02 baselines available.

## Exit criteria
- [x] T1.3.2, T1.3.4a, T1.3.5, T1.3.6, T1.3.7, T1.3.10, T1.3.11a, T1.3.13a green.
- [x] Legacy `countFindingsBySeverity`/`PrintSummary` counting and legacy SARIF generator deleted; goldens unchanged.
- [x] **Lab E2E (D4 Tier 2)** is run at the end of this milestone.

## Rollback
- Revert the last migrated-section commit (or the deletion commit); legacy path remains until then.

## Commit plan
1. `CountBySeverity` + switch both call sites + differential test.
2. SARIF migration, one commit per domain group.
3. Delete legacy counters and legacy SARIF (separate commit, goldens unchanged).
