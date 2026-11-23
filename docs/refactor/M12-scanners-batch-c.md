# M12 — Scanner Decomposition, Batch C (borderline: 81–99 lines) + Phase 3 Method

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M10 (gate with baseline), M11 (characterization for each touched scanner) |
| Blocks | M13 |
| Size | medium (one function per commit) |
| Behavior change | **none** |
| Decisions | — |
| Old plan ref | Phase 3 §3.0, §3.1 Batch C |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): risks R13/R14/R15, Operating Principles 1–2.
- The scanner's M11 characterization tests and golden; `.agents/skills/qa-review`, `architecture-review`.
- Inventory **T0.6.1** is the authority for what is still > 80 lines.

## Phase 3 Method (applies to **every** function in M12, M13, M14 — R13/R14)
1. **Characterize** (M11 tests exist and pass on *current* code). **No characterization → do not touch the function.**
2. **Extract pure parsers first** (take `io.Reader`/string/struct, no filesystem or `/proc` access) → add direct unit tests for the parser.
3. **Extract classifiers** (risk decision as a pure function) → table tests.
4. **Wire** the original function to call the helpers → characterization tests must stay green with **no golden edits**.
5. Each helper has **one nameable responsibility** (no `partA`/`partB`, R15).
6. **One scanner file = one commit (Option B: group same-file functions).** Delete the touched function(s)' baseline allowlist entries (M10) in the same commit.

### Generic scenarios (per extracted helper; apply to M12–M14)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T3.0.1 | Parser: empty, comment-only, blank lines, CRLF, trailing backslash, tabs vs spaces, BOM | Defined behavior, no panic |
| T3.0.2 | Parser: line > 64 KiB (#113) | Not truncated |
| T3.0.3 | Parser: non-UTF8 / NUL bytes | No panic |
| T3.0.4 | Classifier: boundary table (exact threshold of each condition; benign lookalikes) | Same decision as baseline |
| T3.0.5 | Wired function: result-level golden (T0.5.10) | Unchanged |
| T3.0.6 | Wired function: root vs non-root | Same shape; graceful degradation |
| T3.0.7 | Concurrency (scanners using worker pools): `-race -count=20` | Clean |

## Scope — Batch C items
`ScanSudoPrivileges` (sudo) · `ScanVirtualEnvsAndWrappers` · `ScanSystemdOverrides` · `ScanLogrotate` · `ScanPythonHijack` · `ScanModprobeRules` · `Walk` (`internal/walkpool`, **not** in `scanners/`) · `captureProcSnapshot` · `ScanProcEnvAuditor` · `ScanFilePermissions` · `ScanUnixDomainSockets` · `ScanNetworkEnvironment`.

Lines (from the original analysis; T0.6.1 is authoritative): sudo 98, venv_wrap 93, systemd_overrides 92, logrotate 92, python_hijack 91, modprobe 91, `Walk` 89, proc_snapshot 87, proc_env 87, filepermissions 85, sockets 84, `ScanNetworkEnvironment` (network.go) 83.

## Test plan — extra scenarios per item (on top of T3.0.*)
| ID | Item | Scenarios |
| :-- | :-- | :--- |
| T3.1.C1 | `ScanSudoPrivileges` (**untested**) | `NOPASSWD: ALL`; `LD_PRELOAD` keep; `env_keep`; command with wildcard; `!` negation; aliases (`Cmnd_Alias`); `sudo -l` unavailable (non-root) |
| T3.1.C2 | `ScanVirtualEnvsAndWrappers` (**untested**) | Writable `bin/activate`; wrapper script in PATH; benign venv (negative) |
| T3.1.C3 | `ScanSystemdOverrides` / `ScanLogrotate` / `ScanModprobeRules` (**untested**) | Writable drop-in / postrotate script / `install` rule with writable target; each with benign negative |
| T3.1.C4 | `ScanPythonHijack` | Writable dir earlier in `sys.path`; module shadowing; benign |
| T3.1.C5 | `Walk` (`internal/walkpool`) | Worker pool: 0 files, 1 file, 100k files, cancellation, panic in handler, error propagation, `-race -count=50`; ordering not relied upon; FD limit respected |
| T3.1.C6 | `captureProcSnapshot` / `ScanProcEnvAuditor` (**proc_env untested**) | Process vanishing mid-read (`ENOENT`); unreadable `/proc/<pid>/environ`; huge env; non-root |
| T3.1.C7 | `ScanFilePermissions` / `ScanUnixDomainSockets` / `ScanNetworkEnvironment` (**untested**) | Boundary mode bits (0777, 0775 with group membership, sticky); socket world-writable; network env with proxy/credentials in env |

### Regression tests
- Per function: its M11 characterization suite and result-level golden, unmodified.

### Gates
- Build, vet, `-race` (and `-count=20` where concurrency is involved), standards gate with shrinking baseline.

## Entry criteria
- M10 landed; each scanner's M11 characterization tests are merged **before** its function is touched.

## Exit criteria
- [x] All Batch C functions ≤ 80 lines (verified via T0.6.1 inventory / gate); T3.0.* and T3.1.C* green; baseline allowlist entries removed.
- [x] CHANGELOG entry per function commit (or per scanner), `graphify update .`.

## Rollback
- Revert the single-function commit.

## Commit plan
- One function per commit, ordered by risk (smallest first): `ScanNetworkEnvironment` → `ScanUnixDomainSockets` → `ScanFilePermissions` → … → `Walk`.
