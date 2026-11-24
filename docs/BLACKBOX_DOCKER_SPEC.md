# Black-Box Linux Privilege Escalation Docker Testbed Specification

> **Purpose:** Independent specification for constructing an isolated Docker testbed to evaluate a Linux privilege escalation auditing binary strictly as a **black box**.
> **Anti-Bias Rule:** Construct all fixtures from real-world Linux administration and offensive security principles (MITRE ATT&CK, GTFOBins, CIS/STIG benchmarks). Do **not** inspect, reference, or reverse-engineer the target scanner's source code, internal heuristics, or string patterns.

---

## 1. User Accounts & Execution Context

| Role | Username | Purpose |
| :--- | :--- | :--- |
| **Primary Unprivileged Target** | `tester` | Primary non-root user (`UID >= 1000`, login shell `/bin/bash`, home `/home/tester`). All unprivileged scans run as `tester`. |
| **Secondary Peer / Service User** | `appuser` | Unprivileged peer account (`UID >= 1000`, separate primary group) used to test cross-user isolation, file ownership boundaries, and session/socket ownership controls. |
| **Privileged Account** | `root` | Standard `UID 0` owner for SUID binaries, system units, scheduled tasks, and sensitive configuration files. |

---

## 2. Files to Create

Create all testbed artifacts inside a dedicated `blackbox/` directory so they remain cleanly separated from the scanner source tree:

| File | Responsibility |
| :--- | :--- |
| `blackbox/Dockerfile` | Multi-package Debian/Ubuntu-based image installing required system tooling (`gcc`, `binutils`, `sudo`, `cron`, `at`, `xinetd`, `logrotate`, `tmux`, `screen`, `python3`, `git`, `openssh-server`, `dbus`, `polkitd`, `udev`, `kmod`, `libcap2-bin`, `procps`, `net-tools`, `iproute2`), creating `tester` and `appuser`, compiling C fixtures, running setup scripts, and defaulting to `tester`. |
| `blackbox/fixtures_src/suid_rel.c` | Compiled SUID-root binary executing a relative command via `system()` / `execvp()` (compiled in `-O0`, `-O2`, `-Os`, and `strip -s` variants). |
| `blackbox/fixtures_src/suid_rpath.c` | Compiled SUID-root ELF binary linked with a custom `RPATH` / `RUNPATH` pointing to a `tester`-writable library directory. |
| `blackbox/fixtures_src/suid_lib.c` & `libcustom.c` | Compiled SUID-root binary dynamically linked against a custom shared library in a writable directory. |
| `blackbox/fixtures_src/cap_binary.c` | Compiled binary granted dangerous Linux capabilities via `setcap` (e.g., `cap_setuid+ep`) plus a benign capability control (e.g., `cap_net_bind_service+ep`). |
| `blackbox/fixtures_src/benign_controls.c` | Deceptive benign binaries: (1) SUID-root binary calling an absolute path safely, (2) non-executing binary containing command-like strings in `printf()` only (no `system`/`popen`/`exec*` imports), and (3) user-owned non-SUID binary. |
| `blackbox/setup_positive_vectors.sh` | Idempotent build-time script provisioning all **Positive Exploit Triggers** (vulnerable files, permissions, configs, scripts, hooks, units, and directories). |
| `blackbox/setup_negative_controls.sh` | Idempotent build-time script provisioning **Deceptive Benign Controls** (safe lookalikes that must produce zero alerts) alongside positive fixtures. |
| `blackbox/entrypoint.sh` | Runtime boot script starting background state required for dynamic checks (dummy processes with environment variables, `tmux`/`screen` sockets, Unix domain sockets, listening loopback services, active `cron`/`at` state, mock cloud metadata listener or config, etc.) before handing off to `tester`. |
| `blackbox/manifest.json` | Machine-readable ground-truth inventory mapping every planted artifact path/identifier to its category, expected classification (`TP` vs `TN`), and attack chain membership for unbiased precision/recall scoring. |
| `blackbox/run_blackbox_eval.sh` | Clean evaluation harness that executes the compiled target binary inside the running container as `tester` and scores detections against `blackbox/manifest.json`. |

---

## 3. Required Vector Domains (Positive Triggers & Negative Controls)

Every domain below **must** include at least one **real exploitable positive trigger** (`TP`) and at least one **deceptive benign negative control** (`TN`) so both recall and false-positive rate are measured.

### A. Credentials, Secrets & Sensitive Files
1. **Sensitive Files & Cleartext Secrets:** Config files, `.env` files, database/VPN configs, and backup files containing credentials (plus benign configs containing non-secret words like `SECRET_ENABLED=false` or documentation comments as negative controls).
2. **Shell Command History:** `.bash_history` and `.zsh_history` (including Zsh extended history timestamp prefixes) containing inline passwords/tokens (plus benign commands with `-p` non-password flags like `mkdir -p` or `lsof -p`).
3. **Process Environment Variables:** Live running root/service processes exposing credentials in `/proc/<pid>/environ` (plus processes owned by `tester` and benign env vars like `DBUS_SESSION_BUS_ADDRESS` or `COLORTERM`).
4. **SSH Keys & Agent Sockets:** Readable privileged private keys, writable `authorized_keys` / `.ssh` directories (including `authorized_keys` with `command="..."` restrictions), and accessible `SSH_AUTH_SOCK` sockets (plus `0600` public keys, `known_hosts`, and `tester`'s own keys).
5. **X11 Session Cookies:** World/group-readable `.Xauthority` files paired with active display environment variables (plus `0600` owner-only `.Xauthority`).
6. **Systemd `EnvironmentFile=`:** Root systemd service referencing a readable/writable `EnvironmentFile` containing secrets or injectable variables (plus root-only `0600` environment files).
7. **Critical File Permissions:** Weak permissions on `/etc/passwd`, `/etc/shadow` (or backup copies), `/etc/sudoers`, `/etc/crontab`, `/etc/ld.so.conf`, etc. (plus standard hardened permissions as control).

### B. Binaries, Execution & Dynamic Linking
8. **SUID & SGID Binaries:** Non-standard SUID-root binaries, SUID scripts, SGID `shadow`/privileged-group binaries, and binaries in custom directories (plus standard OS SUIDs like `passwd`, `su`, `sudo`, `mount` as controls).
9. **SUID Exploit Mechanics & Compiler Variants:** SUID binaries calling relative commands (with leading whitespace, chained `&&`/`;` commands, flags), compiled with `-O0`, `-O2`, `-Os`, and stripped (`strip -s`) (plus deceptive benign binary printing command names with `printf()` and no exec imports).
10. **Linux Capabilities:** Binaries with high-risk capabilities (`cap_setuid`, `cap_setgid`, `cap_dac_override`, `cap_dac_read_search`, `cap_sys_admin`, `cap_sys_ptrace`, `cap_chown`, `cap_fowner`) (plus benign `cap_net_bind_service`).
11. **ELF `RPATH` / `RUNPATH`:** Privileged ELF binaries with writable `RPATH`/`RUNPATH` directories (plus standard `/usr/lib` non-writable RPATH control).
12. **SUID Writable Shared Libraries & Linker Hijack:** SUID binary loading a `.so` from a writable directory, writable `/etc/ld.so.preload`, writable `/etc/ld.so.conf.d/*`, and writable `/etc/nsswitch.conf` targets (plus root-owned `0644` linker configs).

### C. Privilege Delegation & Access Policy
13. **Sudo Privileges & Tokens:** User `sudo -l` rules including `ALL`, `NOPASSWD`, `SETENV`, `LD_PRELOAD`/`LD_LIBRARY_PATH` in `env_keep`, GTFOBins/shell-escape commands, `find -exec`, container CLIs (`docker`/`kubectl`), and weak sudo timestamp/TTY settings (`!tty_tickets`, large `timestamp_timeout`) (plus safe restricted entries such as `/usr/bin/killall` or `/usr/bin/wall` without `ALL` wildcards to verify no false positives).
14. **Sudoers Drop-ins:** Writable `/etc/sudoers.d` directory or drop-in rule files (plus root-owned `0440` drop-in files).
15. **PAM Configuration:** Writable `/etc/pam.d/*` files, `pam_exec.so` calling writable scripts, `pam_env.so` writable env files, `nullok` passwordless auth lines, `@include` chains, and `\` line continuations (plus standard hardened `common-auth`).
16. **Polkit Rules & Legacy PKLA:** Permissive `.rules` files in `/etc/polkit-1/rules.d` and `/usr/share/polkit-1/rules.d`, plus legacy `.pkla` local authority files allowing passwordless privileged actions (plus restrictive `AUTH_ADMIN` rules).
17. **D-Bus System Policy:** `/etc/dbus-1/system.d` or `/usr/share/dbus-1/system.d` configs allowing unprivileged users to invoke sensitive service methods (plus standard restrictive policies).

### D. Scheduled Tasks, Daemons & System Initialization
18. **Cron Jobs & Wildcard Injection:** Writable scripts referenced in `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*`, including `@reboot`/`@daily`/`@hourly` schedules, `%` stdin syntax, writable cron directories (`/etc/cron.daily`, etc.), and root cron commands using unquoted `*` wildcards (`tar`, `chown`, `chmod`, `rsync`) in a writable directory (plus root-owned scripts and safe quoted/absolute cron maintenance jobs).
19. **Systemd Units, Timers, Overrides & Generators:** Writable `.service`/`.timer` units, writable `ExecStart=` binaries (including paths with spaces wrapped in quotes), writable `/etc/systemd/system/*.d` drop-in override files, and writable systemd generator directories (plus standard root-owned `0644` units).
20. **`at` Jobs & `anacron`:** Writable `/etc/anacrontab`, writable scripts referenced by `anacrontab`, and writable `at` spool/script targets (plus clean `0600` root-owned configs).
21. **SysV Init Scripts & `tmpfiles.d`:** Writable `/etc/init.d/*` scripts and writable `/etc/tmpfiles.d/*.conf` or insecure `tmpfiles.d` target paths (plus root-owned `0755`/`0644` controls).
22. **`logrotate` & `xinetd`:** Writable `logrotate` configs or writable `prerotate`/`postrotate`/`firstaction`/`lastaction` target scripts (including scripts passed with flags/arguments); writable `xinetd` configs, `includedir` targets, multi-service files, and writable `server =` binaries running as root (plus disabled services and non-writable root binaries).
23. **Package Manager Hooks:** Writable `apt`/`dpkg` hook configs or scripts (`Pre-Invoke` / `Post-Invoke`) (plus standard read-only distro hooks).

### E. Filesystem, Paths, Mounts & Kernel/Hardware Hooks
24. **`PATH` Hijacking & World-Writable Files:** Writable directory present in `PATH`, world-writable system/service binaries or root-owned files, and world-writable directories missing the sticky bit (plus user-owned temp files in `/tmp` as negative controls).
25. **`fstab` & Mount Configurations:** Insecure `/etc/fstab` options (`user`, `users`, `exec`, `suid` without `nosuid`/`noexec`) and writable `/etc/fstab`; `/dev/shm` lacking `noexec`/`nosuid` for payload staging (plus hardened `nodev,nosuid,noexec` entries).
26. **NFS Exports & Local Mounts:** `/etc/exports` containing `no_root_squash` or `insecure`, plus weak local/NFS mount configurations (plus `root_squash,ro` controls).
27. **`udev` Rules & `modprobe` Configs:** Writable `/etc/udev/rules.d/*.rules` or writable `RUN+=` scripts; writable `/etc/modprobe.d/*.conf` or `install`/`remove` rules (including tab-separated `install\t` and wrapper commands with arguments) (plus `/bin/false` or `blacklist` rules).

### F. Shell Profiles, Language Runtimes & Developer Tooling
28. **Shell RC & MOTD / `profile.d`:** Writable `~/.bashrc`, `~/.profile`, `~/.zshrc`, `/etc/profile`, `/etc/bash.bashrc`, `/etc/environment`, sourced scripts (`source` / `.`), `/etc/profile.d/*`, and `/etc/update-motd.d/*` (plus root-owned `0644`/`0755` controls).
29. **Python Hijack & Virtual Environments:** Writable directories on Python `sys.path` / `site-packages` / `dist-packages` imported by privileged scripts; writable `venv` `bin/activate`, symlinked venvs, `lib64` `site-packages`, standalone `site-packages`, and writable root-called wrapper scripts in `/usr/local/bin` (plus root-owned `0755` site-packages).
30. **Git Hooks:** Writable `.git/hooks/*` in shared repositories, nested repositories, bare repositories, and repositories using custom `core.hooksPath` in `.git/config` (plus non-writable root-owned hooks and `*.sample` files).

### G. Processes, Sessions, Sockets, Containers & Kernel Baseline
31. **Processes, `ptrace`, Sysctl & Kernel Config:** Permissive `kernel.yama.ptrace_scope = 0`, `kernel.dmesg_restrict = 0`, `kernel.unprivileged_bpf_disabled = 0`, readable/insecure kernel config artifacts, and `auditd` disabled/writable rules.
32. **Sessions & Unix Domain Sockets:** Hijackable `tmux` / `screen` sockets belonging to another/privileged user; writable/accessible privileged Unix domain sockets (plus `tester`'s own session sockets and standard safe system sockets as negative controls).
33. **Network Connections, Environment & Cloud Metadata:** Suspicious listening loopback/wildcard service ports, writable `/etc/hosts`, proxy environment leaks, and cloud metadata config/endpoint artifacts.
34. **Container Escape & Snap/Flatpak Confinement:** Container indicators (`/.dockerenv`, cgroups), accessible `/var/run/docker.sock` / `/run/docker.sock`, `docker`/`lxd` group membership, dangerous container capabilities/host mounts/host PID simulation, and Snap/Flatpak confinement misconfigurations.
35. **Groups, Services, Packages, SubUID & Kernel CVEs:** Privileged group memberships (`adm`, `disk`, `shadow`, `docker`, `video`, `lxd`), `/etc/subuid` & `/etc/subgid` user-namespace delegation paired with `max_user_namespaces > 0`, outdated/vulnerable package/kernel baseline triggers (plus normal unprivileged user groups).

---

## 4. Required Attack Chains (Multi-Step Scenarios)

The testbed must allow the target scanner to observe **all 52 multi-step privilege escalation chains** by ensuring their constituent preconditions coexist realistically:

1. **Writable Scheduled Task Execution:** Writable script referenced by a root cron job or systemd timer.
2. **Sudo `LD_PRELOAD` Injection:** Sudo rule preserving `LD_PRELOAD` (`env_keep`) alongside a compiler or writable `.so`.
3. **`/etc/ld.so.preload` Hijack:** Writable `/etc/ld.so.preload` or writable library listed inside it.
4. **SGID Shadow / Password Read:** SGID `shadow` binary or readable shadow file enabling offline credential cracking.
5. **Writable Privileged `authorized_keys` / Key Exposure:** Writable `authorized_keys` or readable privileged SSH private key.
6. **Writable Privileged `.ssh` Directory:** Writable `.ssh` directory owned by a privileged user allowing key replacement.
7. **`ptrace` Process Injection:** `ptrace_scope = 0` paired with a running target process.
8. **Docker Group + Socket Access:** User in `docker` group with accessible Docker socket.
9. **Container Escape Conditions:** Containerized context with privileged capabilities, host mounts, or mounted `docker.sock`.
10. **Writable `PATH` + SUID Relative Exec:** Writable directory in `PATH` paired with a SUID-root binary invoking a relative command.
11. **Terminal Session Hijack:** Accessible `tmux` or `screen` socket owned by another/privileged user.
12. **Writable Service Unit / Binary:** Writable systemd unit file or writable executable launched by a root service.
13. **Critical System File Writability:** Writable `/etc/passwd`, `/etc/shadow`, or `/etc/sudoers`.
14. **Exploitable Linux Capabilities:** Binary with `cap_setuid` / `cap_dac_override` / `cap_sys_admin`.
15. **NFS `no_root_squash` Export:** `/etc/exports` exposing a share with `no_root_squash`.
16. **Permissive Polkit Policy:** Polkit `.rules` or `.pkla` allowing unauthenticated privileged execution.
17. **SUID Binary + Writable Shared Library:** SUID-root ELF loading a `.so` from a writable directory.
18. **Logrotate Root Hook Hijack:** Writable logrotate config or root-executed `postrotate`/`prerotate` script.
19. **Systemd `EnvironmentFile` Hijack:** Writable/readable `EnvironmentFile` consumed by a root service.
20. **PAM Module / Config Hijack:** Writable PAM config, `.so` module, or `pam_exec.so` target script.
21. **X11 Cookie Hijack:** Readable `.Xauthority` file with active display environment.
22. **Kernel / Package CVE + Local Execution:** Vulnerable kernel/package baseline with local execution context.
23. **Passwordless / Blank Authentication Service:** Service or PAM entry permitting blank/passwordless auth (`nullok` / unauthenticated daemon).
24. **Permissive D-Bus System Policy:** D-Bus config granting `allow` to unprivileged callers for a privileged service.
25. **Exploitable SUID/SGID Script or Env Vector:** SUID script or SUID binary with insecure environment/relative execution.
26. **Systemd Drop-In Override Hijack:** Writable `/etc/systemd/system/*.d` override directory or target.
27. **SUID ELF `RPATH`/`RUNPATH` Hijack:** SUID ELF binary with writable `RPATH` or `RUNPATH` directory.
28. **Udev Root Rule Hijack:** Writable udev rule or `RUN+=` script executed by `udevd`.
29. **Writable Cron Drop-In Directory:** Writable `/etc/cron.d` or `/etc/cron.daily` directory.
30. **Process Environment Credential Leak:** Readable `/proc/<pid>/environ` exposing a secret/token.
31. **Package Manager Hook Hijack:** Writable `apt`/`dpkg` pre/post-invoke hook.
32. **Dynamic Linker / NSS Resolution Hijack:** Writable `/etc/ld.so.conf.d/*` or `/etc/nsswitch.conf` target.
33. **Modprobe Rule Hijack:** Writable `/etc/modprobe.d/*` rule or `install`/`remove` target script.
34. **Cloud Metadata Exposure:** Accessible cloud metadata endpoint or credential artifact.
35. **Virtualenv / Wrapper Script Hijack:** Writable Python virtualenv or root-invoked wrapper script.
36. **Password Reuse Across Accounts:** Cleartext credential discovered in files/history/env matching a local/root account.
37. **Cron / Script Wildcard Injection:** Root script using unquoted `*` with `tar`/`chown`/`chmod`/`rsync` in a writable directory.
38. **Python Module / `sys.path` Hijack:** Writable Python `site-packages` or module directory imported by a privileged script.
39. **Sudoers Drop-In Hijack:** Writable `/etc/sudoers.d` directory or drop-in file.
40. **Shell RC Poisoning:** Writable shell startup file (`.bashrc`, `/etc/profile`, or sourced script).
41. **`at` Job Hijack:** Writable `at` spool job or script invoked by `atd`.
42. **Insecure `fstab` Mount Configuration:** Weak `/etc/fstab` mount flags (`user`, `exec`, `suid`) or writable `fstab`.
43. **Snap / Flatpak Confinement Escape:** Writable snap helper or weak confinement setup.
44. **Git Hook Poisoning:** Writable `.git/hooks/*` or `core.hooksPath` hook in a shared repository.
45. **Xinetd Root Service Hijack:** Writable `xinetd` config or `server` binary running as root.
46. **MOTD / `profile.d` Script Hijack:** Writable `/etc/update-motd.d/*` or `/etc/profile.d/*` script.
47. **Sudo Credential Cache / TTY Token Reuse:** Permissive `timestamp_timeout` / `!tty_tickets` or active sudo token.
48. **Insecure Sysctl Kernel Surface:** Weak sysctl parameters (`ptrace_scope`, `dmesg_restrict`, `unprivileged_bpf_disabled`).
49. **SubUID / User Namespace Escalation:** `subuid`/`subgid` delegation with unprivileged user namespaces enabled.
50. **Weak Local / NFS Mount Options:** Mounted share missing `nosuid`/`noexec` protections.
51. **`/dev/shm` Payload Delivery:** Executable/SUID-capable `/dev/shm` mount used for staging.
52. **`systemd-tmpfiles` Drop-In Hijack:** Writable `/etc/tmpfiles.d/*` config or insecure target path.

---

## 5. Acceptance Criteria for the Docker Testbed

1. **Zero Source Leakage:** The `blackbox/` directory and scripts must never read or depend on the target scanner's Go source code (`cmd/`, `core/`, `scanners/`, `models/`).
2. **Self-Contained & Reproducible:** `docker build -f blackbox/Dockerfile -t talaria-blackbox .` builds cleanly without manual intervention.
3. **Unprivileged Default Execution:** Running the container starts all runtime fixtures via `entrypoint.sh` and executes verification as `tester`.
4. **Confusion Matrix Ready:** Every planted artifact in `setup_positive_vectors.sh` and `setup_negative_controls.sh` is accounted for in `blackbox/manifest.json` with `TP` / `TN` labels so Recall, Precision, and False Positive Rate can be computed automatically.
5. **Target Binary Decoupled:** The compiled scanner binary is mounted or copied in at evaluation time (e.g., `/usr/local/bin/talaria`), ensuring the testbed image itself stays unbiased across scanner versions.
