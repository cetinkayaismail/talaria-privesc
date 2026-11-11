# M13 — Scanner Decomposition, Batch B (medium: 100–129 lines)

| Field | Value |
| :-- | :-- |
| Status | not started |
| Depends on | M12 (method established; baseline shrinking), M11 for each touched scanner |
| Blocks | M14 |
| Size | medium (one function per commit) |
| Behavior change | **none** |
| Decisions | — |
| Old plan ref | Phase 3 §3.1 Batch B |

## Read first
- [`M12-scanners-batch-c.md`](M12-scanners-batch-c.md): **Phase 3 Method and T3.0.* apply here unchanged.**
- [`../../refactoring_plan.md`](../../refactoring_plan.md): risks R13/R14; Facts F5/F8.

## Scope — Batch B items
- `ScanDBusPolicy` (`scanners/container.go`, 126L), `ScanContainer` (113L), `parseDBusAllowRules` (91L)
- `genericContentScan` (`scanners/secrets.go`, 122L), `ScanSecrets` (91L), `ScanRootSecrets` (90L), `ScanMailSpools` (86L)
- `ScanSessionHijack` (`scanners/sessions.go`, 112L)
- `ScanFilePermissionsExploit` (`scanners/fileperms_exploit.go`, 111L)
- `scanSudoersDropinInternal` (`scanners/sudoers_dropin.go`, 110L)
- `ScanSystemVersions` (`scanners/vulnerabilities.go`, 108L)
- `scanSnapAuditInternal` (`scanners/snap_audit.go`, 103L)
- `auditRuleBlock` (`scanners/polkit.go`, 100L)
- `auditHistoryLine` (`scanners/history.go`, 100L)

(Line counts from the original analysis; T0.6.1 is authoritative.)

## Test plan — extra scenarios per item (on top of T3.0.*)
| ID | Item | Pain point | Scenarios |
| :-- | :-- | :-- | :--- |
| T3.1.B1 | `ScanDBusPolicy`, `parseDBusAllowRules`, `ScanContainer` (**untested**) | XML-like policy parsing; container detection heuristics (cgroup, `.dockerenv`) | `<allow send_destination>` with root-only context vs any user; malformed XML; cgroup v1/v2 strings; `.dockerenv` present/absent; privileged-container indicators |
| T3.1.B2 | `genericContentScan`, `ScanSecrets`, `ScanRootSecrets`, `ScanMailSpools` (**untested**) | Regex-heavy; scoped root (#115); binary-file skip; line length (#113) | Real-looking secret vs placeholder; secret in line > 64 KiB; binary file; scoped `RootPath`; mail spool readable by group; false-positive strings (`password=` in docs) |
| T3.1.B3 | `ScanSessionHijack` (**untested**) | tmux/screen socket ownership & perms | Socket owned by other user + world-writable; own socket (negative); dangling socket |
| T3.1.B4 | `ScanFilePermissionsExploit` (**untested**) | Exploit-specific path/perm combos | Each exploit pattern positive + near-miss negative |
| T3.1.B5 | `scanSudoersDropinInternal` | `#includedir`; files with `.`/`~` in the name are ignored by sudo | Dropin with `NOPASSWD: ALL`; ignored file name (negative); writable dropin; syntax errors |
| T3.1.B6 | `ScanSystemVersions` | Version compare edge cases | Vulnerable/boundary/fixed versions; unparsable version string |
| T3.1.B7 | `scanSnapAuditInternal` | Snap channel/confinement parsing | Classic confinement; strict (negative); missing snap dir |
| T3.1.B8 | `auditRuleBlock` (polkit, **untested**) | JS-ish rule syntax | `return polkit.Result.YES` for any user; group-restricted (negative); comments |
| T3.1.B9 | `auditHistoryLine` (**untested**) | Secret patterns in shell history | `mysql -p<pass>`, `curl -u user:pass`, `export TOKEN=`; benign `ls`; very long line |

### Regression tests
- Per function: its M11 characterization suite + result-level golden unchanged.

### Gates
- Build, vet, `-race`, standards gate with shrinking baseline.

## Entry criteria
- M12 exit criteria met; M11 tests merged for each scanner touched here.

## Exit criteria
- All Batch B functions ≤ 80 lines; T3.0.* and T3.1.B* green; baseline entries removed; changelog per commit.

## Rollback
- Revert the single-function commit.

## Commit plan
- One scanner file per commit (Option B — functions in the same file grouped in one commit): `ScanSystemVersions`, `scanSnapAuditInternal`, `auditRuleBlock`, `auditHistoryLine`, `scanSudoersDropinInternal`, `ScanSessionHijack`, `ScanFilePermissionsExploit`, `scanners/secrets.go` (`ScanMailSpools`/`ScanRootSecrets`/`ScanSecrets`/`genericContentScan`), `scanners/container.go` (`parseDBusAllowRules`/`ScanDBusPolicy`/`ScanContainer`).
