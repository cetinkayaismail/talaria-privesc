# M01 — Reporting Goldens, Snapshots & Completeness Meta-Tests

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M00 |
| Blocks | M03, M08, M09 |
| Size | medium (test code + golden files) |
| Behavior change | **none** |
| Decisions | D3 (rule-ID snapshot source), D4 Tier 1 |
| Old plan ref | Phase 0 §0.2, §0.3, §0.4 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): Facts F4, F6, F7, risks R1, R5, R8, R11.
- M00 helper and fixture; `cmd/report.go`, `core/reporting.go`, `core/sarif.go`, `core/graph.go`, `core/intelligence.go`, `cmd/dispatch.go`.

## Scope
1. **Golden outputs** for JSON, SARIF, full text report, **both legacy severity counters kept separate**, attack-chain list, graph dump (sorted nodes + edges).
2. **Registry & inventory invariants** (module registry, chain registry).
3. **Completeness meta-tests** (anti-shotgun-surgery).

## Pain points
- The two severity counters disagree (F4): their goldens must stay **separate** so the delta is documented.
- Determinism: baseline outputs must be provably stable (T0.2.5) before they are trusted.
- Graph/chain output order must be defined (sorted) or goldens flap.

## Test plan

### New tests — goldens (§0.2)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.2.1 | Generate JSON from fixture, compare with golden | Byte-identical |
| T0.2.2 | Generate SARIF from fixture, compare; also validate it parses as SARIF 2.1.0-shaped JSON (required keys) | Byte-identical + schema-shape OK |
| T0.2.3 | Generate text report, compare | Byte-identical |
| T0.2.4 | Record `countFindingsBySeverity` and `PrintSummary` counts **separately** for the fixture | Two distinct goldens; documents the F4 delta |
| T0.2.5 | Run each generator 20× | Output identical every run (proves determinism of baseline) |
| T0.2.7 | Attack-chain list: names + order from the fixture | Pinned |
| T0.2.8 | Graph dump: sorted node IDs, sorted edge triples, counts | Pinned |
| T0.2.9 | Per-module `ctx.Out` console output golden from `BuildModuleRegistry` runners | Pinned (protects M08 inline CLI printing) |

### New tests — registry & inventory (§0.3)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.3.1 | Registry snapshot: ordered list of `Name`, `Aliases`, `Phase`, `NeedsIO` | Pinned (~55 modules) |
| T0.3.2 | All module names and aliases are unique, lower-case, non-empty | Pass |
| T0.3.3 | Every `--module`/alias accepted by CLI resolves to exactly one descriptor | Pass |
| T0.3.4 | Chain registry snapshot: 52 chain names, order, count | Pinned |
| T0.3.5 | Every chain has ≥1 positive and ≥1 negative test referencing it (grep-based meta-test over `intelligence_test.go`) | Pass; lists offenders |

### New tests — completeness (§0.4)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.4.1 | Reflection: every `ScanReport` field is referenced by text report, summary, graph builder, and SARIF (19 emitted sections + 38 explicit `SARIFRule == nil` per D3) | Fails when a new field is added but not wired |
| T0.4.2 | Every `*Result` type in `scanners/` (including `KernelVulnerability`) is reachable from `ScanReport` | Pass |

> T0.3.5 may initially list offenders (chains lacking positive/negative tests). Record them as a **known-gap list** and close the gaps in M09 (T2.2.2/T2.2.3); do not fail the milestone on the list itself.

### Regression tests
- All existing tests unchanged and green.

### Gates
- Build, vet, `-race`, standards gate; golden files reviewed **by a human once** before commit.

## Entry criteria
- M00 exit criteria met.

## Exit criteria
- [x] T0.2.1–T0.2.5, T0.2.7–T0.2.9, T0.3.1–T0.3.5, T0.4.1, T0.4.2 green (known-gap list recorded for T0.3.5).
- [x] `go test -race -count=5 ./...` green.
- [x] CHANGELOG entry; `graphify update .`.

## Rollback
- Revert the M01 merge; production code is untouched.

## Commit plan
1. Golden JSON + SARIF + text.
2. Legacy counter goldens (two separate files).
3. Chain list + graph dump goldens.
4. Registry + chain snapshots.
5. Completeness meta-tests.
