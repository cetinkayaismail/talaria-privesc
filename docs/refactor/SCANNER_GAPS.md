# Talaria Scanner Gaps — Pre-Black-Box Remediation Backlog

> **Status:** Resolved — all 22 recorded gaps below have been fixed and verified (ready for black-box testing per [BLACKBOX_DOCKER_SPEC.md](../BLACKBOX_DOCKER_SPEC.md)).
> **Sources:** `docs/refactor/STATE.json` (`gaps`, M11–M14) and M14 5-specialist `audit-orchestrator` observations.

---

## 1. False-Positive & Detection Logic Bugs

| Scanner | Gap / Behavior | Impact |
| :--- | :--- | :--- |
| `scanners/ssh_keys.go` | `isWritableBy` checks owner/group/other bits with sequential `if`s and falls through to `S_IWOTH` without POSIX DAC owner/group short-circuit precedence (unlike `UserContext.CanWrite`). | Can false-positive on `0002`/`0466` files owned by `currentUID`; also `info.Sys()` vs `UserContext.CanWrite` inconsistency. |
| `scanners/sudo.go` | `checkSudoDanger` uses substring match for `ALL`, matching unrelated commands such as `killall` and `wall`. | False positives on benign sudoers entries containing `killall`/`wall`. |
| `scanners/history.go` | Zsh extended-history prefix (`: <timestamp>:<elapsed>;cmd`) breaks `fields[0]` command parsing. | Misses or misparses Zsh history entries. |
| `scanners/fileperms_exploit.go` | `systemSUIDs` skips entries when `suid-env` is false. | Misses exploitable non-env vectors on those binaries. |
| `scanners/proc_env.go` | `SECRET` substring match is overly broad; `captureProcSnapshot` ignores `p.UID`. | False positives on benign env vars containing `SECRET` and cross-user context loss. |
| `scanners/systemd_overrides.go` | Space-splitting (`strings.Fields`) breaks quoted `ExecStart` paths containing spaces. | Misses or truncates quoted unit command paths. |
| `scanners/cronjobs.go` | `parseFile` passes unused `currentUID int` to `analyzeCronLine` (which calls `GetUserContext()` directly). | Minor dead-parameter hygiene; no runtime impact. |
| `scanners/cronjobs.go` | `analyzeCronLine` checks `len(fields) < 6` only, so `@reboot`/`@daily`/`@hourly` (2+ fields) and `%` stdin escapes are not parsed as special cron schedules. | Misses `@reboot` / `@daily` cron jobs. |

---

## 2. Missing Vector Coverage (Planned in M12–M14 Specs, Not Yet Implemented)

| Scanner | Missing Vector / Feature | Notes |
| :--- | :--- | :--- |
| `scanners/shell_rc.go` | Does not parse `source` / `.` sourced scripts inside RC files (quoted, `~/`, `$()`, backticks). | Currently audits writability/creatability of the 8 RC/environment files only. |
| `scanners/git_hooks.go` | Does not follow `core.hooksPath` in `.git/config` or walk nested repositories beyond top-level subdirs of `defaultSharedRepoDirs`. | Misses repos using custom `core.hooksPath` or nested paths. |
| `scanners/xinetd.go` | Does not handle `includedir` directives or multiple `service` `{}` blocks in a single file. | Single-service-per-file assumption; `serverBinary` overwritten on last `server =`. |
| `scanners/pam.go` | Does not follow `@include` directives, `\` line continuations, or flag `nullok` passwordless auth lines. | Only inspects `pam_exec.so`, `pam_env.so`, and `.so` writability per single line. |
| `scanners/polkit.go` | Misses `/usr/share/polkit-1/rules.d` and legacy `.pkla` local authority files. | Only inspects `/etc/polkit-1/rules.d`. |
| `scanners/logrotate.go` | Script extraction skips arguments / multi-line script blocks. | Misses scripts invoked with flags/args in `postrotate`/`prerotate`. |
| `scanners/modprobe.go` | Misses `install\t` (tab separator), `remove` rules, and wrapper commands with arguments. | Only parses space-separated `install` targets. |
| `scanners/venv_wrap.go` | Skips symlinked directories, `lib64`, and standalone `site-packages` outside standard venv layouts. | Misses hijackable packages in `lib64` or symlinked venvs. |
| `scanners/ssh_keys.go` | Does not parse `authorized_keys` options (`command="..."`, `from=`) or resolve user lookup via `CachedUserName` (`scanners/context.go`). | Only counts lines starting with `ssh-`/`ecdsa-` and calls `user.LookupId`. |

---

## 3. Hardcoded Paths, Pruning & Testability Gaps

| Scanner | Gap / Observation | Notes |
| :--- | :--- | :--- |
| `scanners/sockets.go` | `searchPaths` is local; `walkpool.Walk` uses `nil` `skipDir` and walks full `/var/lib` and `/home`. | Performance / traversal scope risk on large hosts. |
| `scanners/cronjobs.go` & `scanners/writeable.go` | `scanSystemdTimersInternal`, `ScanWritableServices`, and `auditMotdHijackTarget` pass `nil` `skipDir` to `walkpool.Walk` (note: `/run` is in `GlobalIgnoreDirs`, so `ShouldIgnore` cannot be passed verbatim for `/run/systemd/system`). | Narrow directories today, but worth a targeted pruning guard if symlinked/deep subdirs appear. |
| `scanners/ssh_keys.go` | `auditUserSSHDir` calls `os.Stat(filePath)` on every file in `.ssh/` before checking `isPrivateKeyFileName` or `"authorized_keys"`. | Extra `stat` syscall on `known_hosts`, `config`, `.pub` files. |
| Hardcoded host paths (`STATE.json`) | `network.go` (`/etc/hosts`, `/etc/resolv.conf` in `ScanNetworkEnvironment`), `writeable.go` (`/etc`, `/lib`, `/run` in `ScanSystemdGenerators` / `ScanWritableServices`), `pam.go` (`/etc/pam.d` in `ScanPAM`), `cronjobs.go` (`ScanCronJobs`, `ScanAnacronWritability`), `container.go` (`/.dockerenv`, `/proc`, `/etc/dbus-1`), `sessions.go` (`/tmp/tmux-*`, `/var/run/screen`), `fileperms_exploit.go`, `filepermissions.go`, `history.go`, `polkit.go`, `logrotate.go`, `systemd_overrides.go`, `modprobe.go`, `proc_env.go` (`captureProcSnapshot` `/proc`). | Several top-level scanners still pass hardcoded host paths directly instead of `*Internal(paths...)` wrappers, limiting pure temp-dir E2E unit testing. |
| `testdata/lab_e2e/root_report.json` | Stored baseline was recorded on host kernel `6.12.94+deb13-amd64` (`max_user_namespaces=62046`), while current host runs `6.12.117+deb13-amd64` (`max_user_namespaces=62045`). | Causes a 4-line host-environment diff in `./scripts/lab_e2e.sh`; either normalize host kernel version/namespace count in `lab_e2e_test.go` or refresh baseline with explicit approval before final verification. |
