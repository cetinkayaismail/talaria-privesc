# M03 — Severity Counter Reconciliation Diff Table (Decision D1)

This document records the section-by-section comparison of Talaria's two legacy severity counters and the canonical **Decision D1** rule across all 57 finding sections of `models.ScanReport`:

1. **`cmd` Legacy Counter:** `cmd/report.go:countFindingsBySeverity` (used by `EvaluatePolicyGate` for `--fail-on`).
   - String matching helper `addSeverity(s)`: `strings.Contains(strings.ToUpper(s), "CRITICAL" | "HIGH" | "MEDIUM")`.
2. **`core` Legacy Counter:** `core/reporting.go:PrintSummary` (used for terminal summary output).
   - String matching helper `countRisk(s)`: `switch strings.ToUpper(s)` exact match against `"CRITICAL"`, `"HIGH"`, `"MEDIUM"` (except `Writeable`, which used case-sensitive `==`).
3. **Canonical D1 Counter (`models`):**
   - String matching helper `NormalizeSeverity(s)`: trim whitespace, upper-case, extract **leading whole-word token** (`[A-Z]+`), match against `{CRITICAL, HIGH, MEDIUM, LOW, INFO}` else `UNKNOWN`.
   - **Security-first on omission:** counts `DockerSockets` and `TmpfilesD` (omitted in `cmd`), `FilePermissions.IsWorldWritable` (omitted in `core`), and `SudoPrivileges.RiskLevel` fallthrough (omitted in `core`).
   - **False-positive guard preservation:** preserves `IsDangerous` guards on `Writeable`, `KernelConfig`, and `SudoTokens` (omitted in `core`) and per-CVE `PatchStatus == "likely_patched"` / `sub.IsCritical` / `!report.AuditMode` logic on `Vulnerabilities` (omitted in `core`).

---

## Aggregate Totals on Deterministic 57-Section Fixture (`NewDeterministicReport`)

| Counter | CTF Mode (`AuditMode=false`) | Audit Mode (`AuditMode=true`) |
| :--- | :--- | :--- |
| **Legacy `cmd.countFindingsBySeverity`** | `Critical: 97, High: 72, Medium: 3` | `Critical: 96, High: 72, Medium: 3` |
| **Legacy `core.PrintSummary`** | `Critical: 100, High: 41, Medium: 3` | `Critical: 99, High: 41, Medium: 3` |
| **Canonical D1 Counter** | **`Critical: 101, High: 76, Medium: 3`** | **`Critical: 100, High: 76, Medium: 3`** |

### Why Totals Change Under Canonical D1
- **Compared to `cmd.countFindingsBySeverity` (`+4 Critical, +4 High, +0 Medium`):**
  - `DockerSockets`: was `0/0/0` (omitted in `cmd`) → now `2 Critical, 2 High, 0 Medium` (`+2 Critical, +2 High`).
  - `TmpfilesD`: was `0/0/0` (omitted in `cmd`) → now `2 Critical, 2 High, 0 Medium` (`+2 Critical, +2 High`).
  - All other 55 sections match `cmd.countFindingsBySeverity` on the deterministic fixture.
- **Compared to `core.PrintSummary` (`+1 Critical, +35 High, +0 Medium`):**
  - `Writeable`: `core` lacked `if w.IsDangerous` and used case-sensitive `==` (`1/0/0`) → canonical preserves `if w.IsDangerous` and normalizes `RiskLevel` (`2/2/0`, `+1 Critical, +2 High`).
  - `33` `RiskLevel`-bearing sections (`Secrets`, `NetworkConnections`, `Packages`, `KernelConfig`, `HistorySecrets`, `Logrotate`, `EnvFileResults`, `PAMResults`, `SysctlResults`, `SystemdOverrides`, `SubUIDResults`, `MountResults`, `ELFRPathResults`, `AuditdResults`, `UdevResults`, `CronDirResults`, `ProcEnvResults`, `LDNSSResults`, `ModprobeResults`, `CloudMetaResults`, `VenvWrapResults`, `SudoTokens`, `Wildcards`, `PythonHijack`, `SudoersDropin`, `ShellRC`, `AtJobs`, `Fstab`, `SnapAudit`, `GitHooks`, `Xinetd`, `DockerSockets`, `TmpfilesD`): `core`'s `switch strings.ToUpper(level)` dropped `"HIGH (confirmed)"` (`+1 High` per section × 33 = `+33 High`).
  - Additionally on non-fixture inputs: `KernelConfig` and `SudoTokens` gain `if r.IsDangerous` guard; `Vulnerabilities` uses per-CVE `PatchStatus == "likely_patched"` (`MEDIUM`) and `sub.IsCritical`; `FilePermissions` adds `f.IsWorldWritable`; `SudoPrivileges` adds `else NormalizeSeverity(s.RiskLevel)`.

---

## 57-Section Canonical Reconciliation Table (`T1.0.9`)

| # | Section | Element Type | `cmd` Legacy Rule | `core` Legacy Rule | Canonical D1 Rule | Fixture CTF (`cmd` → `core` → **D1**) | Status |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `Secrets` | `SensitiveFileResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/3/1` → `2/2/1` → **`2/3/1`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 2 | `SecretContent` | `SecretMatch` | Not counted (informational snippet) | Not counted (informational snippet) | Not counted (`INFO`, no severity field) | `0/0/0` → `0/0/0` → **`0/0/0`** | IDENTICAL (Informational `T1.0.5`) |
| 3 | `SUID` | `SUIDResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 4 | `SGID` | `SUIDResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 5 | `SudoPrivileges` | `SudoPrivilege` | `if r.HasLDPreload \|\| r.IsDangerous -> CRITICAL; else if r.NoPassword -> HIGH; else addSeverity(r.RiskLevel)` | `if r.HasLDPreload \|\| r.IsDangerous -> CRITICAL; else if r.NoPassword -> HIGH` (no `else`) | `if r.HasLDPreload \|\| r.IsDangerous -> CRITICAL; else if r.NoPassword -> HIGH; else NormalizeSeverity(r.RiskLevel)` | `6/0/0` → `6/0/0` → **`6/0/0`** | F4-BRANCH (`core` omitted `RiskLevel` fallthrough) |
| 6 | `Capabilities` | `CapabilityResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 7 | `CronJobs` | `CronJobResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `6/0/0` → `6/0/0` → **`6/0/0`** | IDENTICAL |
| 8 | `NetworkConnections` | `NetworkConnection` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 9 | `NFSExports` | `NFSExport` | `if r.HasNoRootSquash -> CRITICAL; else addSeverity(r.RiskSummary)` | `if r.HasNoRootSquash -> CRITICAL; else countRisk(r.RiskSummary)` | `if r.HasNoRootSquash -> CRITICAL; else NormalizeSeverity(r.RiskSummary)` | `6/0/0` → `6/0/0` → **`6/0/0`** | D1-STRING-NORM (on `else` branch) |
| 10 | `Processes` | `ProcessResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 11 | `Sockets` | `SocketResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 12 | `Writeable` | `WriteableResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.RiskLevel == "CRITICAL"/"HIGH"/"MEDIUM"` (no `IsDangerous`, case-sensitive) | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `1/0/0` → **`2/2/0`** | F4-GUARD + D1-STRING-NORM (`core` lacked `IsDangerous` & case-insensitivity) |
| 13 | `SystemdTimers` | `SystemdTimer` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 14 | `FilePermissions` | `FilePermissionResult` | `if r.IsDangerous -> CRITICAL; else if r.IsWorldWritable \|\| r.CanWrite -> HIGH` | `if r.IsDangerous -> CRITICAL; else if r.CanWrite -> HIGH` | `if r.IsDangerous -> CRITICAL; else if r.IsWorldWritable \|\| r.CanWrite -> HIGH` | `1/0/0` → `1/0/0` → **`1/0/0`** | F4-BRANCH (`core` omitted `IsWorldWritable`) |
| 15 | `Groups` | `GroupResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 16 | `PATHHijack` | `PATHResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 17 | `SSHKeys` | `SSHKeyResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 18 | `PtraceScope` | `*PtraceResult` | `if r != nil && r.IsDangerous -> CRITICAL` | `if r != nil && r.IsDangerous -> CRITICAL` | `if r != nil && r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 19 | `ContainerEscape` | `ContainerResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 20 | `DBusPolicy` | `DBusResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `6/0/0` → `6/0/0` → **`6/0/0`** | IDENTICAL |
| 21 | `Services` | `ServiceResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 22 | `Packages` | `PackageResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 23 | `Vulnerabilities` | `VersionInfo` | `if v.IsDangerous`: per `sub` in `v.Vulnerabilities`: if `v.Software == "Kernel"` (`if !AuditMode && sub.IsCritical && sub.PatchStatus != "likely_patched" -> CRITICAL`) else (`if sub.PatchStatus == "likely_patched" -> MEDIUM else CRITICAL`) | `if v.IsDangerous`: if `v.Software == "Kernel" && AuditMode` skip else `CRITICAL` (once per `VersionInfo`, ignores `PatchStatus`) | Preserves `cmd` per-CVE rule: `if v.IsDangerous`, iterate `v.Vulnerabilities` with `AuditMode`, `sub.IsCritical`, and `sub.PatchStatus == "likely_patched"` (`MEDIUM`) guards | `1/0/0` → `1/0/0` → **`1/0/0`** (Audit: `0/0/0`) | F4-VULN-GUARD (`core` counted per-software & ignored `PatchStatus`) |
| 24 | `SessionHijack` | `SessionResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 25 | `KernelConfig` | `KernelConfigResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `countRisk(r.RiskLevel)` (no `IsDangerous` guard) | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/3/0` → `1/2/0` → **`1/3/0`** | F4-GUARD + D1-STRING-NORM (`core` lacked `IsDangerous` & dropped `"HIGH (confirmed)"`) |
| 26 | `PolkitRules` | `PolkitResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 27 | `HistorySecrets` | `HistoryResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 28 | `XAuthority` | `XAuthResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 29 | `Logrotate` | `LogrotateResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 30 | `EnvFileResults` | `EnvFileResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 31 | `PAMResults` | `PAMResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 32 | `SysctlResults` | `SysctlResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 33 | `SystemdOverrides` | `SystemdOverrideResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 34 | `SubUIDResults` | `SubUIDResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/2/1` → `1/1/1` → **`1/2/1`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 35 | `MountResults` | `MountResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 36 | `ELFRPathResults` | `ELFRPathResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 37 | `AuditdResults` | `AuditdResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/2/1` → `1/1/1` → **`1/2/1`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 38 | `UdevResults` | `UdevResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 39 | `CronDirResults` | `CronDirResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 40 | `ProcEnvResults` | `ProcEnvResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 41 | `LDNSSResults` | `LDNSSResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 42 | `ModprobeResults` | `ModprobeResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 43 | `CloudMetaResults` | `CloudMetaResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 44 | `VenvWrapResults` | `VenvWrapResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 45 | `FilePermsExploit` | `FilePermsExploitResult` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `if r.IsDangerous -> CRITICAL` | `1/0/0` → `1/0/0` → **`1/0/0`** | IDENTICAL |
| 46 | `SudoTokens` | `SudoTokenResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `countRisk(r.RiskLevel)` (no `IsDangerous` guard) | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | F4-GUARD + D1-STRING-NORM (`core` lacked `IsDangerous` & dropped `"HIGH (confirmed)"`) |
| 47 | `Wildcards` | `WildcardResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 48 | `PythonHijack` | `PythonHijackResult` | `if r.IsDangerous { addSeverity(r.RiskLevel) }` | `if r.IsDangerous { countRisk(r.RiskLevel) }` | `if r.IsDangerous { NormalizeSeverity(r.RiskLevel) }` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 49 | `SudoersDropin` | `SudoersDropinResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 50 | `ShellRC` | `ShellRCResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 51 | `AtJobs` | `AtJobResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 52 | `Fstab` | `FstabResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `1/3/0` → `1/2/0` → **`1/3/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 53 | `SnapAudit` | `SnapResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 54 | `GitHooks` | `GitHookResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 55 | `Xinetd` | `XinetdResult` | `addSeverity(r.RiskLevel)` | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `2/2/0` → `2/1/0` → **`2/2/0`** | D1-STRING-NORM (`core` dropped `"HIGH (confirmed)"`) |
| 56 | `DockerSockets` | `DockerSocketResult` | **MISSING** (`0` counted) | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `0/0/0` → `2/1/0` → **`2/2/0`** | **F4-MISSING-CMD** + D1-STRING-NORM (`cmd` omitted section; `core` dropped `"HIGH (confirmed)"`) |
| 57 | `TmpfilesD` | `TmpfilesResult` | **MISSING** (`0` counted) | `countRisk(r.RiskLevel)` | `NormalizeSeverity(r.RiskLevel)` | `0/0/0` → `2/1/0` → **`2/2/0`** | **F4-MISSING-CMD** + D1-STRING-NORM (`cmd` omitted section; `core` dropped `"HIGH (confirmed)"`) |
