# M00 — Test Harness (Fixture, Normalizer, Golden Helper)

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | — |
| Blocks | M01, M02, M11 |
| Size | small (test code only) |
| Behavior change | **none** (no production code touched) |
| Decisions | D4 (Tier 1 must run without Docker) |
| Old plan ref | Phase 0 §0.1 (+ T0.2.6 golden-update guard) |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): Approved Decisions, Verified Facts F3/F5/F7, Operating Principles.
- `models/report.go` (the 57 sections), `cmd/report_test.go`, `core/reporting_test.go`, `core/sarif_test.go` (existing test style).

## Scope
1. **Deterministic `ScanReport` fixture** with at least one finding for every one of the 57 sections, plus edge-case variants (see T0.1.x), using stable timestamps/paths.
2. **Fixture root filesystem tree** under `testdata/` for scanners that honor `RootPath`.
3. **Normalizer** for nondeterministic fields (scan time, hostname, durations, absolute temp paths).
4. **Golden helper**: compare-to-file, with updates only via an explicit flag (never automatic).

## Pain points
- Fixture drift: a new `ScanReport` field added later without fixture coverage (guarded by T0.1.1).
- Goldens silently rewritten by a developer running a plain `go test` (guarded by T0.2.6).
- Tests accidentally reading the developer's real `/etc` (Operating Principle 7).

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.1.1 | Fixture covers every exported `ScanReport` field (reflection walk) | Test fails if a field has zero entries |
| T0.1.2 | Fixture includes a nil `PtraceScope` variant and a populated variant | Both render without panic |
| T0.1.3 | Section with empty slice vs. nil slice | Identical JSON (omitted) and identical text output |
| T0.1.4 | Finding strings containing ANSI escapes, newlines, tabs, unicode, 10k-char strings | Captured in fixture; later gates assert sanitization |
| T0.1.5 | Severity-boundary variants: lowercase `"high"`, `"HIGH (confirmed)"`, `"Critical"`, empty, unknown | Present for every risk-bearing section (needed to expose F4) |
| T0.2.6 | Golden-update workflow requires an explicit flag (e.g. `-update`), never automatic | A plain `go test` can never rewrite goldens |

### Regression tests
- All existing tests keep passing unmodified.

### Gates
- `go build ./... && go vet ./...`, `go test -race ./...`, `go run scripts/enforce_standards.go`.

## Entry criteria
- `main` is green in CI.

## Exit criteria
- [x] T0.1.1–T0.1.5 and T0.2.6 green.
- [x] The fixture + helper are importable by tests in `cmd/`, `core/`, `scanners/`.
- [x] No Docker needed to run the new tests (D4 Tier 1).
- [x] CHANGELOG entry added; `graphify update .` run.

## Rollback
- Revert the M00 merge; no production code depends on it yet.

## Commit plan
1. Fixture builder (one domain of sections per commit if it grows).
2. Fixture root tree under `testdata/`.
3. Normalizer.
4. Golden helper + update-flag guard.
