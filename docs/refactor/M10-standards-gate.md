# M10 — AST Standards Gate with Baseline Allowlist (introduced EARLY)

| Field | Value |
| :-- | :-- |
| Status | not started |
| Depends on | M02 (function-length inventory baseline) |
| Blocks | M12, M13, M14 |
| Size | small |
| Behavior change | **none** to the scanner; CI gate gets stricter (with baseline) |
| Decisions | CI note in Decisions Record (gate already runs in CI) |
| Old plan ref | Phase 3 §3.2 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): Fact F9, risks R16/R17, Decisions Record (CI exists).
- `scripts/enforce_standards.go` (`main` 132L, `checkGoMod`, `isAllowedImport`), `.github/workflows/ci.yml`, `security.yml`.

## Scope — gate specification (decided up-front, R17)
- **Measurement:** function length = `end line − start line + 1` of the `FuncDecl` (comments and blanks included); a closure (`FuncLit`) is measured separately **and** counted inside its parent. State this in the gate output.
- **Scope:** production `.go` files only; `_test.go` files, `testdata/`, and `graphify-out/` excluded.
- **Package gate:** `models` ↛ `scanners/core/cmd`; `scanners` ↛ `core/cmd`; `core` ↛ `cmd`.
- **Baseline allowlist** (`scripts/length_baseline.txt`): created from T0.6.1; only allowed to **shrink**; any new offender or any growth of an allowlisted function fails CI. When a function is fixed, its entry is deleted in the same commit.
- Refactor `main()` (132L → < 60) first so the gate complies with its own rule.
- **CI caution:** the gate already runs in CI, so it **must** ship with the baseline from day one; otherwise CI turns red immediately.

## Pain points
Gate ambiguity (closures, methods, generics, test files, line counting); a buggy gate gives false confidence (it has no tests today); baseline drift; `models → scanners` import currently exists until M04 lands (the package gate must allowlist it until then, or M10 must follow M04).

> **Ordering note:** if M10 lands before M04, the `models ↛ scanners` rule is enabled only after M04 (or temporarily allowlisted and removed in M04). Prefer landing the **length gate first** and the **package gate with M04/M05**.

## Test plan (fixture Go files under `scripts/testdata/`)

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T3.2.1 | Function of exactly 80 lines | Pass |
| T3.2.2 | Function of 81 lines | Fail with file:line and name |
| T3.2.3 | Method with receiver > 80 lines | Fail |
| T3.2.4 | Generic function > 80 lines | Fail |
| T3.2.5 | 90-line closure inside a 100-line parent | Both reported correctly |
| T3.2.6 | Oversized function in `_test.go` | Ignored |
| T3.2.7 | Oversized function listed in baseline | Pass (and flagged "baseline entry can be removed" once fixed) |
| T3.2.8 | Baselined function grows by 1 line | Fail |
| T3.2.9 | `models` file importing `scanners` | Fail |
| T3.2.10 | `scanners` importing `core`; `core` importing `cmd` | Fail |
| T3.2.11 | Allowed direction (`cmd → core`, `scanners → models`) | Pass |
| T3.2.12 | Third-party import / `go.mod` with `require` | Fail (existing `checkGoMod` behavior preserved) |
| T3.2.13 | Syntax-error Go file | Clear error, non-zero exit (not a silent pass) |
| T3.2.14 | Gate on current repo at start of Phase 3 | Passes using baseline |

### Regression tests
- Existing `checkGoMod` / `isAllowedImport` behavior unchanged (T3.2.12).

### Gates
- Build, vet, `-race`, CI green on the PR (the gate runs in CI).

## Entry criteria
- M02 exit criteria met (T0.6.1 inventory exists).

## Exit criteria
- T3.2.1–T3.2.14 green; baseline allowlist committed; CI green.
- (T3.2.15 — gate passes with an **empty** baseline — is the exit criterion of **M14**.)

## Rollback
- Revert the gate commit; CI returns to the previous gate behavior.

## Commit plan
1. Refactor `main()` below the limit (behavior-preserving).
2. Gate fixtures + tests (T3.2.1–T3.2.8).
3. Length gate + baseline.
4. Package-dependency gate (with or after M04).
