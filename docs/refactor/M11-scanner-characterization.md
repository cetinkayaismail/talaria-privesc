# M11 — Scanner Characterization Tests (Waves 1 & 2)

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M00 (only!) |
| Blocks | M12/M13/M14 — **per scanner**, not globally |
| Size | **large, parallelizable** (one scanner per commit) |
| Behavior change | **none** (test code only) |
| Decisions | — |
| Old plan ref | Phase 0 §0.5 |

> This milestone can run **in parallel with M01–M10**. A scanner function may be decomposed in M12–M14 **only after its scanner's characterization tests are merged**.

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): Facts F5/F8, risks R13/R14/R20; `.agents/skills/qa-review`.
- `scanners/linescan.go` (#113), `scanners/context.go` (#115), the scanner under test and its existing neighbors' tests.

## Scope
For each scanner file with no test today: a **positive** fixture (real vulnerable config) and a **negative** boundary fixture (deceptive benign file) → compare result slices to a per-scanner golden.

Untested scanner files (F5): `auditd cloud_meta common container cron_dirs cronjobs elf_rpath env_file filepermissions fileperms_exploit groups history ld_nss logrotate modprobe mounts network nfs packages pam path_hijack polkit proc_env processes secrets sessions sockets ssh_keys subuid sudo sysctl systemd_overrides udev venv_wrap writeable xauthority`.

- **Wave 1 (priority — files hosting oversized functions):** `ssh_keys`, `network`, `writeable`, `pam`, `cronjobs`, `sudo`, `container` (incl. D-Bus), `secrets`, `sessions`, `fileperms_exploit`, `filepermissions`, `history`, `polkit`, `logrotate`, `systemd_overrides`, `modprobe`, `venv_wrap`, `proc_env`, `sockets`.
- **Wave 2:** the remaining untested files.

## Pain points
Scanners read absolute system paths (`/proc`, `/etc`) → need seams (R14): extract **pure parsers** first in M12–M14, but characterization here must use `t.TempDir()`, `RootPath`, or the Docker lab; ownership checks need root → skip or fake; DAC logic must follow #115.

## Test plan (generic scenarios applied to **every** scanner)

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T0.5.1 | Positive: canonical vulnerable input | Finding with expected path/risk/reason |
| T0.5.2 | Negative: lookalike benign input (e.g. comment line containing keyword, root-owned 0644, `nullok` in comment) | **No finding** (FP guard) |
| T0.5.3 | Empty file / missing file / empty directory | No finding, no panic, no error spam |
| T0.5.4 | Malformed line (binary garbage, unterminated quote, CRLF endings, trailing backslash continuation) | No panic; defined result |
| T0.5.5 | Line longer than 64 KiB (regression for #113 `bufio.ErrTooLong`) | Still scanned, not silently truncated |
| T0.5.6 | Permission denied / unreadable path | Degrades gracefully; failure surfaced per #114 |
| T0.5.7 | Symlink loop / dangling symlink | Terminates; no hang |
| T0.5.8 | Run as non-root vs. root (Docker lab) | Same *shape* of output; unprivileged does not crash |
| T0.5.9 | DAC ownership/mode combinations (#115): owner-write, group-write via current group, world-write, sticky dir | Matches POSIX evaluation order |
| T0.5.10 | Result-level golden (JSON of the scanner's result slice) | Pinned for before/after diff in M12–M14 |

### Regression tests
- All existing scanner tests green and unmodified.

### Gates
- Build, vet, `-race`, standards gate; tests must pass on **current** production code (no production edits in this milestone).

## Entry criteria
- M00 helpers available.

## Exit criteria (per scanner, tracked in a checklist)
- [x] T0.5.1–T0.5.10 (applicable ones) green for that scanner; tests pass on unchanged production code.
- [x] **Milestone complete** when Wave 1 and Wave 2 checklists are fully ticked.

## Rollback
- Per-scanner commit revert; production code is untouched.

## Commit plan
- One scanner per commit: `test(scanners): characterization for <scanner>`; Wave 1 first.
