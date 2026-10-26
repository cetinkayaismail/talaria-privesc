# M04 — Restore Pure `models/` (Move Result Types + Permanent Aliases)

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M01, M03 |
| Blocks | M05 |
| Size | medium (mechanical, 5 commits) |
| Behavior change | **none** |
| Decisions | **D2** (aliases permanent; new code uses `models.X`) |
| Old plan ref | Phase 1 §1.1 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): D2 spec, Facts F1/F2/F3, risk R7.
- `models/report.go`, a sample of `scanners/*.go` result types, M01 reflection/golden tests.

## Scope
- Move all 57 exported result structs (56 top-level `*Result`/`VersionInfo` structs + nested `KernelVulnerability` on `VersionInfo.Vulnerabilities`) into domain files (`models/findings_fs.go`, `_system`, `_net`, `_creds`, `_containers`) **one domain per commit**.
- Add `type X = models.X` aliases in `scanners/` for all 57 types (valid per F1/F2). **Per D2 the aliases are the permanent final form** — no later mass-rename; new code uses `models.X` directly.
- Remove `import "talaria/scanners"` from `models/report.go`.

## Pain points
Nested `KernelVulnerability` referenced by `VersionInfo`; unexported helper types/constants in `scanners/`; `%T` / reflection output changes; JSON tag drift; noisy compile errors if moved at once; aliases lingering forever (accepted by D2).

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.1.2 | Import-graph test: `models` has **zero** imports of `scanners/core/cmd` | Pass |
| T1.1.3 | Reflection test: struct field names, order, and `json` tags for all 57 types equal the pre-move snapshot | Identical |
| T1.1.4 | JSON round-trip: marshal → unmarshal → marshal for every type, including `PtraceScope` nil and non-nil | Stable |
| T1.1.5 | Compile-time identity: `scanners.X` and `models.X` interchangeable (assignment test) | Compiles |
| T1.1.6 | Guard: no methods declared on result types in `scanners/` (grep/AST) | Pass |
| T1.1.7 | Grep for `%T` / `reflect.TypeOf` usage on result types in production and tests | None, or updated deliberately |
| T1.1.9 | `go list -deps` snapshot compared to baseline (T0.6.5) | `models` leaf; `scanners → models` only |
| T1.1.10 | **D2:** decision recorded — aliases permanent; revisit only after Phase 3 | Documented in changelog entry for this milestone |
| T1.1.11 | **D2:** new/changed files in `core/` and `cmd/` reference `models.X` rather than `scanners.X` for result types (AST check or review checklist) | Pass; offenders listed |

### Regression tests (run after **each** domain commit)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T1.1.1 | After each domain move: golden JSON/SARIF/text | Byte-identical |
| T1.1.8 | All 35+ existing test files still compile **unmodified** | Pass |

### Gates
- Build, vet, `-race`, standards gate, benchmarks unaffected (no perf budget consumed).

## Entry criteria
- M01 goldens green; M03 landed.

## Exit criteria
- [x] T1.1.1–T1.1.11 green; `models` import-clean; JSON byte-identical.
- [x] CHANGELOG entry (per domain commit or one entry for the milestone, per the repo rule).

## Rollback
- Revert the last domain commit (each is self-contained and green).

## Commit plan
1. `findings_fs.go` + aliases.
2. `findings_system.go` + aliases.
3. `findings_net.go` + aliases.
4. `findings_creds.go` + aliases.
5. `findings_containers.go` + aliases + remove `scanners` import from `models/report.go`.
