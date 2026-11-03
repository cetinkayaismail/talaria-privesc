# M09 — Intelligence Engine, Attack Chains & Graph Decomposition

| Field | Value |
| :-- | :-- |
| Status | done |
| Depends on | M01, M02 |
| Blocks | — (final strict gate in M14 requires all tracks done) |
| Size | **large** (4 sub-steps, separate commits) |
| Behavior change | **none** |
| Decisions | D5 (benchmark ±10%), D4 (Tier 2 lab run after this milestone) |
| Old plan ref | Phase 2 §2.2 |

## Read first
- [`../../refactoring_plan.md`](../../refactoring_plan.md): risks R4/R11/R12; Operating Principle 4 (typed data stays typed).
- `core/intelligence.go` (2,191 lines), `core/graph.go` (815 lines); M01 chain list + graph dump goldens; known-gap list from T0.3.5.

## Scope
- **M09a — Engine:** `RunIntelligenceEngine` (230L) → `evaluateRegisteredChains`, `evaluateGraphPaths`, `deduplicateAndEnrichChains`, `renderChainResults` (≤ 60 each), with an explicit stable sort at one choke point.
- **M09b — Chains:** split the 52 chains into 5 domain files, **after re-checking cross-domain chains** (PasswordReuse, Motd, ProcEnv, Session) against the T0.2.7 snapshot — grouping is cosmetic and must not alter registration order:
  - `core/chains_scheduled.go` (Cron, Timers, AtJobs, Logrotate, Tmpfiles)
  - `core/chains_binaries.go` (SUID, SGID, Capabilities, RPATH, LDPreload, LDNSS, PATH, Python, Venv, Wildcards)
  - `core/chains_auth_creds.go` (Sudo, SudoersDropin, SudoToken, PAM, SSHKeys, PasswordReuse, History, ProcEnv, Session, XAuthority, ShellRC, Motd)
  - `core/chains_services_fs.go` (Systemd, Services, EnvFile, Polkit, DBus, Udev, Xinetd, GitHooks, PackageHook, NFS, Fstab, Shm)
  - `core/chains_kernel_containers.go` (Kernel CVEs, Sysctl, SubUID, Ptrace, Docker, ContainerEscape, Snap, Modprobe, CloudMeta)
- **M09c — Helpers:** `PasswordReuseChain.Evaluate` (114L), `resolveCommandPath` (113L), `enrichTriggerAndMitre` (108L → **ordered rule list**, never a map).
- **M09d — Graph:** `BuildIntelligenceGraph` (715L → < 50-line coordinator + `addFilesystemEdges`, `addScheduledEdges`, `addPrivilegeEdges`, `addServiceAndContainerEdges`, `addCredentialAndGroupEdges`, each ≤ 75).
- **Chains and graph stay on typed result structs** (R4).

## Pain points
Ordering after concurrency; dedupe tie-break rules; `enrichTriggerAndMitre` precedence semantics (R12); `resolveCommandPath` interpreter/flag edge cases; graph node-ID and edge-direction stability; chain `init()`/registration order; cross-domain chains misfiled.

## Test plan

### New tests
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T2.2.2 | Per-chain positive test (vulnerable fixture → chain fires with expected severity, steps, MITRE) | Pass for all 52 (closes T0.3.5 known gaps) |
| T2.2.3 | Per-chain negative test (benign lookalike → chain does **not** fire) | Pass for all 52 |
| T2.2.4 | Engine determinism: run 50× on fixture | Byte-identical chain output |
| T2.2.5 | Engine under `-race -count=20` | Clean |
| T2.2.6 | Deduplication: same chain from registered path and graph path; two chains same target different severity | Same survivor as baseline |
| T2.2.7 | Empty report; report with only one section | No panic; empty/expected chains |
| T2.2.8 | `enrichTriggerAndMitre` **differential**: legacy vs ordered-rule version over every chain name × trigger string recorded in baseline + fuzzed strings | Identical output; ordered list preserves first-match |
| T2.2.9 | `resolveCommandPath` table: absolute path, relative, `env VAR=x cmd`, `bash -c`, `sh -x script`, `python -m mod`, quoted args, `--` terminator, missing binary, symlink | Same as baseline for every row |
| T2.2.10 | `PasswordReuseChain.Evaluate`: each credential source alone, in pairs, none; duplicate hashes; empty hashes (`*`, `!`) | Same findings as baseline |
| T2.2.12 | Graph path search (DFS) results: same paths, same order, cycle-safe | Identical; terminates on cyclic graph |
| T2.2.13 | Graph builder with nil/empty sections | No panic |
| T2.2.14 | Benchmark engine + graph | Within ±10% of T0.6.3 (D5) |
| T2.2.15 | Function-length inventory for `core/` | All ≤ 80 |
| T2.2.16 | Import check: `core` does not import `cmd` | Pass |

### Regression tests (after **each** sub-step M09a–d / each chain-domain move)
| ID | Scenario | Expected |
| :-- | :--- | :--- |
| T2.2.1 | Chain registry snapshot (T0.3.4) after each domain move | Identical names, count (52), order |
| T2.2.11 | Graph dump (sorted nodes/edges, counts) per domain builder and combined | Identical to T0.2.8 |

### Gates
- Build, vet, `-race` (and `-count=20` on `core`), standards gate, benchmark gate (D5).
- **Lab E2E (D4 Tier 2)** at the end of this milestone.

## Entry criteria
- M01 goldens/snapshots; M02 baselines and lab script.

## Exit criteria
- [x] T2.2.1–T2.2.16 green; zero functions > 80 lines in `core/`; lab diff clean.
- [x] `skills` pass before merge: `architecture-review`, `optimization-review`, `qa-review`.

## Rollback
- Revert the last sub-step commit.

## Commit plan
1. M09a engine functions + stable-sort choke point.
2. M09b: one chain domain file per commit (5 commits).
3. M09c: one helper per commit (3 commits), each with its differential/table test first.
4. M09d: one domain edge builder per commit, then the coordinator.
