# M07 — Strangler Migration II: Text Report & Legacy Deletion

| Field | Value |
| :-- | :-- |
| Status | done (d71fd7b) |
| Depends on | M06 |
| Blocks | — (end of Phase 1 track) |
| Size | **large** (riskiest output; migrate in small batches) |
| Behavior change | **none** |
| Decisions | D1, D5 |
| Old plan ref | Phase 1 §1.3 steps 3–4 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): risks R1/R3/R19, D5 spec.
- `cmd/report.go:GenerateTextReport` (700 lines); M01 text golden; M05 section registry.

## Scope
- Text report → registry-driven, **section by section**. Sections with unique layouts keep a **custom renderer hook**; the generic renderer is allowed only where the golden proves it equivalent.
- Legacy `GenerateTextReport` blocks deleted **last**, after a full differential run.
- Single sanitization choke point for ANSI escapes (CWE-150) and `0600` report permissions, if not already completed in M06.

## Pain points
Unique per-section layouts (column widths, emoji, truncation, conditional fields); section ordering; sanitization/permissions choke points; the final deletion commit being too large (keep it separate).

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.3.3 | Section order in text report equals baseline order | Identical |
| T1.3.4b | Differential test: legacy text generator vs new on 1,000 seeded random reports | Identical (legacy kept test-only until deletion) |
| T1.3.8 | ANSI escape (`\x1b[`), `\r`, NUL in finding strings → text and console output | Sanitized at the single output choke point (CWE-150) |
| T1.3.9 | Report written to file | Mode `0600` |
| T1.3.11b | Line-length of the new text-report functions | ≤ 80 lines each (gate) |
| T1.3.13b | **D5:** text report benchmark after each migrated batch | ≤ +10% time/allocs vs baseline (medians) |

### Regression tests (after **each** migrated section batch)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.3.1 | Full text golden | Byte-identical |
| T1.3.10 *(defined in M06; re-run)* | JSON output unchanged | Byte-identical to T0.2.1 |
| T1.3.6 *(defined in M06; re-run)* | SARIF rule-ID snapshot | Byte-identical (D3) |

### Final step
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.3.12 | Final deletion commit: legacy functions gone, goldens unchanged | Pass |

### Gates
- Build, vet, `-race`, standards gate, benchmark gate (D5).

## Entry criteria
- M06 exit criteria met.

## Exit criteria (end of old Phase 1)
- [x] T1.3.1, T1.3.3, T1.3.4b, T1.3.8, T1.3.9, T1.3.10, T1.3.11b, T1.3.12, T1.3.13b green.
- [x] All of M00–M07 tests green; benchmarks within thresholds; `models` import-clean.
- [x] **Lab E2E (D4 Tier 2)** diff clean except the documented M03 delta.
- [x] `skills` pass before merge: `architecture-review`, `security-review`, `optimization-review`, `qa-review`.

## Rollback
- Revert the last migrated batch (or the deletion commit); legacy blocks remain until T1.3.12.

## Commit plan
1. Migrate text sections in batches by domain (fs / system / net / creds / containers), one commit each.
2. Sanitization + permissions choke point (if not done earlier).
3. Differential run over the full corpus.
4. Delete legacy blocks (separate commit).
