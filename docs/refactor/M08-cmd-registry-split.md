# M08 — `cmd/` Registry Split & `Execute` Decomposition

| Field | Value |
| :-- | :-- |
| Status | done (ad70ac8) |
| Depends on | M01, M02 |
| Blocks | — (final strict gate in M14 requires all tracks done) |
| Size | medium |
| Behavior change | **none** |
| Decisions | D4 (Tier 2 lab run after this milestone) |
| Old plan ref | Phase 2 §2.1 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): Fact F6, F8 (#114), risks R8/R9/R10.
- `cmd/dispatch.go` (`ModuleDescriptor`, `DispatchContext`, `BuildModuleRegistry`), `cmd/cmd.go:Execute`; M01 registry snapshot.

## Scope
- `cmd/dispatch.go`: `DispatchContext`, `ModuleDescriptor`, `RunPhase`, top-level `BuildModuleRegistry()` concatenating domain slices (≤ 60 lines).
- `cmd/modules_filesystem.go`: `suid`, `sgid`, `capabilities`, `writeable`, `file_perms`, `file_perms_exploit`, `elf_rpath`, `fstab`, `mounts`, `tmpfiles` (each runner in its own helper ≤ 50 lines).
- `cmd/modules_credentials.go`: `secrets`, `ssh_keys`, `history`, `sudo`, `sudo_tokens`, `sudoers_dropin`, `pam`, `shadow`/`groups`, `session_hijack`, `xauthority`, `proc_env`.
- `cmd/modules_services_cron.go`: `cron`, `cron_dir`, `systemd_timers`, `systemd_overrides`, `services`, `at_jobs`, `logrotate`, `env_files`, `xinetd`, `udev`, `auditd`, `polkit`.
- `cmd/modules_runtime_env.go`: `processes`, `network`, `sockets`, `nfs`, `container`, `docker_sockets`, `dbus`, `kernel`, `sysctl`, `subuid`, `ptrace`, `packages`, `vulnerabilities`, `path_hijack`, `ld_nss`, `modprobe`, `cloud_meta`, `venv_wrap`, `wildcards`, `python_hijack`, `shell_rc`, `snap_audit`, `git_hooks`.
- Decompose `cmd/cmd.go:Execute` (119 lines → < 60) by extracting flag validation and pre-scan setup into helpers.
- **Migration order:** one module at a time (move runner → run registry snapshot → commit) or one domain at most.

## Pain points
Captured variables from the enclosing closure scope; concurrent modules sharing state; registration order; `NeedsIO` flags (FD exhaustion on large FS); inline CLI printing vs #114 atomic buffering; per-module default paths (e.g. `secrets` target lists depending on `RootPath`); `Aliases` and `--help` text; modules lost in the move.

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T2.1.3 | Each module run against an empty fixture root | No panic; no error; empty result |
| T2.1.4 | Each module run against the positive fixture | Result slice equals per-module golden (T0.5.10) **and** buffered `ctx.Out` console text equals T0.2.9 golden |
| T2.1.5 | `RootPath != "/"` vs `"/"` for `secrets` (scoped root, #115) | Same search targets as baseline |
| T2.1.6 | Phase-1 modules run concurrently under `-race -count=20` | No race, no deadlock |
| T2.1.7 | Phase-2 (correlated) modules observe Phase-1 results | Same inputs as baseline |
| T2.1.8 | `NeedsIO` set exactly as baseline; semaphore acquired/released once per module (including on panic/error) | Pass; no leaked slot |
| T2.1.9 | Concurrent modules writing console output (#114) | Each module's output block is contiguous, never interleaved |
| T2.1.10 | A module returning an error | Surfaced to the user; other modules continue |
| T2.1.11 | `--module` selection by name and by every alias; unknown name | Same selection / same error text |
| T2.1.12 | Phase-ordering: Phase 1 completes before Phase 2 starts | Pass |
| T2.1.13 | `Execute`: table-driven flag validation (conflicting flags, missing values, invalid paths, `--help`) | Same exit codes and messages as baseline |
| T2.1.15 | Function-length inventory & `scripts/length_baseline.txt` | All `cmd/` functions ≤ 80; `cmd/` entries removed from baseline |

### Regression tests (after **every** moved module/domain)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T2.1.1 | Registry snapshot (T0.3.1) | Identical |
| T2.1.2 | Registry count == 55+ baseline and names unique | Pass |

### End-of-milestone
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T2.1.14 | Full E2E lab scan (root + non-root) — **D4 Tier 2** | Normalized diff clean vs T0.7 |

### Gates
- Build, vet, `-race` (and `-count=20` on `cmd`), standards gate.

## Entry criteria
- M01 registry snapshot and M02 lab script available.

## Exit criteria
- [x] T2.1.1–T2.1.15 green; zero functions > 80 lines in `cmd/`; lab diff clean.

## Rollback
- Revert the last domain/module commit.

## Commit plan
1. Extract `DispatchContext` helpers needed by runners (no behavior move).
2. One domain per commit (filesystem → credentials → services/cron → runtime/env), module-by-module if a domain is risky.
3. `BuildModuleRegistry` becomes the concatenator.
4. `Execute` decomposition.
