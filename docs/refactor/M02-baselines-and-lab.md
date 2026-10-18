# M02 — Baselines, Benchmarks & Scripted Lab E2E

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M00 |
| Blocks | M06, M08, M09, M10 |
| Size | medium (scripts, tests, baseline data) |
| Behavior change | **none** |
| Decisions | D4 (three-tier testing), D5 (performance budget) |
| Old plan ref | Phase 0 §0.6, §0.7 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): D4 and D5 specs, risks R18–R21.
- `Dockerfile.lab`, `docker-compose.lab.yml`, `.github/workflows/ci.yml`, `security.yml`, `Makefile`.

## Scope
1. **Baselines (metrics):** function-length inventory, benchmarks, import-graph snapshot.
2. **End-to-end lab snapshot:** real binary in the Docker lab (root and non-root), normalized outputs stored as the E2E baseline.
3. **One-command script** performing the lab E2E diff (D4 Tier 2).
4. **CI tier wiring:** Tier 1 runs in the existing `go test -race ./...`; Docker-dependent tests are excluded from it; Tier 3 nightly workflow is optional and added only after the script is stable.

## Pain points
- Benchmark noise makes a +10% gate flaky (R18) → noise check T0.6.6 and gate dry-run T0.6.7 before trusting it.
- Lab output contains nondeterministic data (time, pids) → normalizer from M00 must cover E2E output.
- Docker-dependent tests accidentally running in default CI (T0.7.7).
- The existing CI already runs `enforce_standards.go`; nothing added here may turn it red.

## Test plan

### New tests — baselines (§0.6)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.6.1 | Machine-generated inventory of every production function > 80 lines (name, file, length) committed as `baseline` | Source of truth; replaces hand-counted tables |
| T0.6.2 | Benchmark: text/SARIF/JSON/summary generation on a large synthetic report (e.g. 50k findings in SUID/perms/secrets) | Baseline ns/op, B/op, allocs/op recorded as **median of ≥ 10 runs** (D5) |
| T0.6.3 | Benchmark: intelligence engine + graph build on fixture and on large synthetic report | Baseline recorded (median of ≥ 10 runs) |
| T0.6.4 | Full scan wall time on Docker lab (3 runs, median) | Baseline recorded; later tolerance ≈ ±5% (D5) |
| T0.6.5 | Package import graph snapshot (`go list -deps` per package) | Baseline; shows `models → scanners` violation to be removed |
| T0.6.6 | Benchmark noise check: run the baseline benchmark twice back-to-back on the same code | Medians within ±3%; if not, increase iterations before trusting the +10% gate (D5) |
| T0.6.7 | Perf-gate dry run: artificially slowed code path (test-only) trips the +10% check | Gate demonstrably fails when it should |

### New tests — end-to-end lab (§0.7)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.7.1 | Full scan as root in lab → normalized JSON/SARIF/text | Stored baseline |
| T0.7.2 | Full scan as unprivileged user | Stored baseline |
| T0.7.3 | Two consecutive runs diff clean after normalization | Proves baseline is stable |
| T0.7.4 | Report file written with `0600` perms | Pinned (guards R19) |
| T0.7.5 | **D4:** a single scripted command performs T0.7.1–T0.7.3 end-to-end and prints a normalized diff | One command, non-zero exit on any diff |
| T0.7.6 | **D4:** script is runnable by a developer with only Docker installed (no manual steps, no host `/etc` reads) | Pass on a clean checkout |
| T0.7.7 | **D4:** Tier-1 suite (goldens, differential, snapshots, `-race`) runs **without Docker** | Pass; Docker-dependent tests are clearly separated (build tag or env guard) |

### Regression tests
- All M00/M01 tests and all existing tests green.

### Gates
- Build, vet, `-race`, standards gate; CI stays green.

## Entry criteria
- M00 exit criteria met (the normalizer is reused here).

## Exit criteria
- T0.6.1–T0.6.7 and T0.7.1–T0.7.7 green.
- Baseline numbers recorded in the CHANGELOG entry for this milestone.
- Decision recorded: Tier 3 nightly workflow added now in `.github/workflows/lab-e2e-nightly.yml` (03:00 UTC + `workflow_dispatch`) since `./scripts/lab_e2e.sh` passed consecutive stability verification.
- `go test -race -count=5 ./...` green; CI green.

## Rollback
- Revert the M02 merge; no production code depends on it. Baseline files are data only.

## Commit plan
1. Function-length inventory + import-graph snapshot.
2. Benchmarks + noise check + gate dry-run.
3. Lab E2E script + baselines.
4. CI tier wiring (build tags/env guard); optional nightly workflow.
