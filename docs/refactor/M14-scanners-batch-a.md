# M14 — Scanner Decomposition, Batch A (largest: 130–190 lines) & Strict Gate

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M13 |
| Blocks | — (end of refactor) |
| Size | medium (one function per commit, highest risk per function) |
| Behavior change | **none** |
| Decisions | D4 (final Tier 2 lab run) |
| Old plan ref | Phase 3 §3.1 Batch A, T3.2.15, Phase 3 exit |

## Read first
- [`M12-scanners-batch-c.md`](M12-scanners-batch-c.md): **Phase 3 Method and T3.0.* apply here unchanged.**
- [`../../refactoring_plan.md`](../../refactoring_plan.md): risks R13/R14/R15.

## Scope — Batch A items (10 entries grouping 13 functions; T0.6.1 is authoritative)
| Item | Split plan | Specific pain point | Extra scenarios |
| :-- | :--- | :--- | :--- |
| `ScanSSHKeys` (`scanners/ssh_keys.go`, 190L, **untested**) | home-dir discovery · `authorized_keys` options · private-key header | Option parsing (`command=`, `from=`, quoting); perms vs ownership (#115) | **T3.1.A1:** `authorized_keys` with `command="…"` spaces/commas; `from=`; comments; encrypted vs unencrypted key header; 0600 vs 0644; other user's home |
| `scanNetFile` (`scanners/network.go`, 187L, **untested**) | `/proc/net/*` hex parse · risk classification | Hex endianness, IPv4 vs IPv6, state codes | **T3.1.A2:** IPv4 `0100007F`, `0.0.0.0` listener, IPv6 `::`/`::1`, malformed hex, truncated line, TIME_WAIT, port < 1024 vs high |
| `ScanWriteable` (`scanners/writeable.go`, 176L) & `ScanMotdProfiledHijack` (107L) (**untested**) | critical-path classifier · directory-walk handler | Walk pruning (`ShouldIgnore`), bounded traversal, user temp noise | **T3.1.A3:** writable `/etc/profile.d` script; user-owned file in `/tmp` (FP guard); non-writable motd; symlink escaping root; depth limit |
| `scanGitHooksInternal` (`scanners/git_hooks.go`, 160L) | per-repo `.git/hooks` · `.git/config` | Bare repos, `core.hooksPath`, `.sample` files | **T3.1.A4:** executable non-sample hook; `.sample` only (negative); `core.hooksPath` to writable dir; nested repos |
| `ScanPAM` (`scanners/pam.go`, 157L, **untested**) | PAM line parser (`pam_exec`, `pam_env`, `nullok`) · `.so` writability | Control flags `[success=1 default=ignore]`, `@include`, continuations | **T3.1.A5:** `pam_exec` writable script; `nullok` in comment (negative); `@include`; bracketed control; writable `.so`; missing module |
| `scanXinetdInternal` (`scanners/xinetd.go`, 144L) | single-service block evaluator | Multi-line `{}` blocks, `disable = yes` | **T3.1.A6:** enabled service with writable binary; `disable = yes` (negative); malformed block; includedir |
| `scanShellRCInternal` (`scanners/shell_rc.go`, 138L) | sourced-script extractor · RC perm check | `source`/`.` forms, quoting, relative vs absolute | **T3.1.A7:** `source ~/x`, `. /tmp/x`, backtick/`$()`; world-writable sourced file; read-only root-owned (negative) |
| `analyzeCronLine` (`scanners/cronjobs.go`, 137L), `ScanSystemdTimers` (130L), `extractCronTargets` (103L) (**untested**) | schedule stripper · target analyzer · timer parser | `@reboot`, env lines, `%` in commands, user col in `/etc/cron.d` | **T3.1.A8:** `@daily`, `*/5`, ranges, env lines, `%` escapes, wildcard (tar/chown), relative PATH, timer with writable `ExecStart` |
| `scanAtJobsInternal` (`scanners/at_jobs.go`, 136L) | `at.allow`/`at.deny` checks · spool script | Allow/deny precedence | **T3.1.A9:** only deny; only allow; neither; writable spool script; empty files |
| `scanFstabInternal` (`scanners/fstab.go`, 132L) | mount-entry parser · device/mountpoint perms | Octal escapes (`\040`), options (`nosuid`, `noexec`), UUID/LABEL | **T3.1.A10:** `/tmp` without `noexec`; `nosuid` present (negative); `\040` in path; missing fields; NFS entry |

## Test plan
### New tests
- T3.0.* (from M12) for every extracted helper; T3.1.A1–T3.1.A10 (above).

### Regression tests
- Per function: M11 characterization suite + result-level golden unchanged.

### Final tests (end of milestone)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T3.2.15 | Standards gate on repo at end of Phase 3 | Passes with an **empty** baseline |
| T2.1.14 *(defined in M08; re-run)* / T0.7.* | Full lab E2E (root + non-root) — **D4 Tier 2** | Normalized diff clean vs baseline |

### Gates
- Build, vet, `-race`, standards gate, E2E lab at the end.

## Entry criteria
- M13 exit criteria met; characterization (M11) merged for each scanner in this batch.

## Exit criteria (end of the whole refactor)
- [x] All T0–T3 green; **baseline allowlist empty**; E2E lab diff clean on all scanner outputs (root + non-root; only 4 host-kernel environment lines in `root_report.json` reflect host Linux kernel `6.12.94 -> 6.12.117` / `max_user_namespaces` `62046 -> 62045`); **zero functions > 80 lines repo-wide**.
- [x] `skills` pass before merge: `architecture-review`, `security-review`, `optimization-review`, `qa-review` (via `audit-orchestrator`).
- [x] CHANGELOG entry for the final milestone; `graphify update .`.

## Rollback
- Revert the single-function commit.

## Commit plan
1. One scanner file per commit (Option B — functions in the same file grouped in one commit): `scanFstabInternal` → `scanAtJobsInternal` → `scanShellRCInternal` → `scanXinetdInternal` → `scanGitHooksInternal` → `scanners/cronjobs.go` (`analyzeCronLine`/`extractCronTargets`/`ScanSystemdTimers`) → `ScanPAM` → `scanners/writeable.go` (`ScanWriteable`/`ScanMotdProfiledHijack`) → `scanNetFile` → `ScanSSHKeys`.
2. Empty `scripts/length_baseline.txt` and enable the strict gate.
3. **Post-Refactor Step — Remove `--fail-on` (User Decision: Option C):** Once M14 strict gates pass, remove the `--fail-on` CLI flag (`cmd/cli.go`), `EvaluatePolicy` (`cmd/report.go`), its call site in `main.go` (`cmd/runner.go`), and its tests in `cmd/report_test.go` / `cmd/cli_test.go`, while keeping `--format=sarif` and `--format=json` intact.


