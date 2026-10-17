# M05 — Reporting Contract & Self-Registering Section Registry

| Field | Value |
| :-- | :-- |
| Status | not started |
| Depends on | M04 |
| Blocks | M06 |
| Size | medium (new code, additive) |
| Behavior change | **none** (new code is not yet consumed by generators) |
| Decisions | D1, D3 (rule metadata frozen), D5 (benchmark) |
| Old plan ref | Phase 1 §1.2 (+ T0.4.3) |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): D1/D3/D5 specs, risks R3/R4/R5/R6/R18.
- M03 `NormalizeSeverity`; existing SARIF rule metadata in `core/sarif.go`.

## Scope
`models/contract.go`: a **reporting-only** contract (described, not coded here). Required properties:

| Property | Requirement | Reason |
| :--- | :--- | :--- |
| Fields | **Ordered list** of key/value pairs — never a Go map | R3 determinism |
| Severity | Normalized upper-case enum + original string preserved | R2, F4 |
| Rule metadata | Optional `SARIFRule *SARIFRuleMeta` populated for the **19 existing SARIF sections** (`nil` for the other 38); **frozen per D3** | R6, D3 |
| `CountInSummary` | Derived from the reconciled M03 rule, not hand-set | R2 |
| Scope | **Reporting only.** Attack chains and graph builder never consume it | R4 |
| Registration | Each section is a **descriptor** (key, title, accessor, optional `SARIFRule`, optional custom text renderer) registered next to its result type — no central 57-way switch | R5 |
| Helpers | Each domain helper ≤ 60 lines | architecture limit |

## Pain points
Lossy normalization (some types have no severity, others compute it in the report layer); only 19 of 57 sections emit SARIF today (D3 requires preserving this exact 19-section set during the refactor); sections with unique text layouts; nil `PtraceScope`; per-finding allocation on large slices.

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.2.1 | For every section: legacy output rows ↔ normalized rows (title, path, reason, severity) | 1:1 equality over the fixture |
| T1.2.2 | Section with zero findings | Contributes nothing; no header emitted |
| T1.2.3 | Field order stable across 100 runs | Identical |
| T1.2.4 | Nil `PtraceScope` and populated `PtraceScope` | No panic; correct rows |
| T1.2.5 | Add synthetic section (test-only) via registration only | Appears in text, SARIF, summary without generator edits |
| T1.2.6 | Section missing from registry but present in `ScanReport` | T0.4.1 fails (completeness guard) |
| T1.2.7 | Import check: `core/intelligence*.go` and `core/graph*.go` do **not** import contract types | Pass |
| T1.2.8 | Benchmark normalization on 50k findings | **D5:** ≤ +10% time/allocs vs T0.6.2 baseline (medians of repeated runs); slices pre-sized |
| T1.2.9 | Severity case/whitespace variants map to the canonical enum | Matches M03 rules |
| T1.2.10 | Finding with ANSI/newline/unicode/huge strings | Preserved in data, sanitized only at output boundary (M06/M07) |
| T0.4.3 | "Add-a-scanner" checklist test: registering a section descriptor wires text, SARIF, and summary automatically (real scanners only touch `scanners/`, `models/`, and `cmd/modules_*.go` — zero edits to report/SARIF/summary generators) | Verified |

### Regression tests
- All M00–M04 goldens byte-identical (generators untouched).

### Gates
- Build, vet, `-race`, standards gate, benchmark gate (D5).

## Entry criteria
- M04 exit criteria met.

## Exit criteria
- T1.2.1–T1.2.10 and T0.4.3 green; goldens unchanged; helpers ≤ 60 lines.

## Rollback
- Revert the M05 merge; generators do not depend on it yet.

## Commit plan
1. Contract types + severity enum wiring.
2. Section descriptor/registry mechanism + completeness tie-in.
3. Descriptors per domain (fs / system / net / creds / containers), one commit each.
4. Benchmarks + synthetic-section test.
