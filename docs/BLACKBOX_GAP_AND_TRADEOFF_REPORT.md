# Talaria Black-Box Evaluation — Gap, False-Positive, Trade-Off & Performance Report

**Date:** 2026-11-24  
**Target Binary:** `bin/talaria` (`refactor/architecture-redesign` @ `8195920`) vs Baseline `talaria` (`Oct 9`)  
**Evaluation Harness:** `testbed/blackbox` (`ubuntu:24.04`, running as `tester` UID `1000`, flags `--scan all --ctf --pass tester --no-color`)  
**References:** [output.md](../output.md) · [expected_results.md](../testbed/blackbox/expected_results.md)

---

## 1. Executive Summary & True Score Adjudication

| Metric | Old Binary (`Oct 9`) | New Binary (`8195920`) | Adjudicated Notes |
|---|---:|---:|---|
| **Raw TP / Total** | `135 / 166` (`81.3%`) | `137 / 166` (`82.5%`) | **+3** fixed (`polkit-share`, `polkit-pkla`, `cron-spool-root`), **-1** regression (`env-leaky-svc`) |
| **Raw FN** | `31` | `29` | Includes `2` already detected (regex mismatch) + `1` OS permission artifact (`polkit-etc`) + `6` container `sudoers.d` `0777` side effects |
| **Raw Strict FP** | `18 / 79` (`22.8%`) | `18 / 79` (`22.8%`) | Includes `1` regex collision (`neg-sshd-listen`) + `6` `[INFO]` listings + **`11` genuine scanner FPs** |
| **Soft Controls Flagged** | `3 / 7` | `3 / 7` | `2` genuine false-exploit alerts (`rpath-safe`, `benign-suid-abs`) + `1` medium filename mention (`neg-env-example`) |
| **Precision / F1** | `88.2%` / `0.846` | `88.4%` / `0.854` | Fixing the `11` genuine FPs + top scanner gaps can push **Recall >93%** and **FPR <3%** |

### Key Separation: True Scanner Defects vs. Testbed/Harness Artifacts
Before modifying scanner code, four findings must be separated from genuine scanner bugs:
1. **Already Detected by Talaria (Harness Regex Mismatch — 2 FNs):**
   - `kernel-config`: `scanners/kernelconfig.go` reported `CONFIG_STRICT_DEVMEM` and `CONFIG_DEVKMEM` (`output.md`), but `cmd/modules_runtime_env.go:311-330` omits the `/boot/config-<uname>` path string expected by `manifest.json`.
   - `dockerenv`: `scanners/container.go:29-34` detected `/.dockerenv` and emitted `Vector: Container Detected: Docker`, omitting the literal string `/.dockerenv`.
2. **Testbed Environment Interactions (7 FNs):**
   - `polkit-etc`: On Ubuntu 24.04, `/etc/polkit-1/rules.d` is `0700 polkitd:root`. `tester` (`UID 1000`) receives `EACCES` when reading the directory.
   - `sudo-*` (`6` entries): Confirmed via live `docker run` check (`su -s /bin/bash tester -c "echo tester | sudo -S -l"`): because the testbed simultaneously sets `/etc/sudoers.d` to `0777` (for Vector 14 `sudoersd-dir`), `sudo` itself prints `sudo: /etc/sudoers.d is world writable` and refuses to load `/etc/sudoers.d/90-tester-lab` (`Sorry, user tester may not run sudo`). However, `scanners/sudo.go` *also* contains real parsing bugs documented in Section 2.3 below.
3. **Harness Regex Collision (`1` FP):**
   - `neg-sshd-listen` (`:22\b`) matched `lxc init ubuntu:22.04 ...` inside the `lxd` group exploit hint. `sshd` on `:22` was **not** flagged.
4. **Harmless `[INFO]` Listings (`6` FPs):**
   - `cap-net-bind`, `neg-std-chage`, `neg-std-chkpwd`, `neg-cron-maint`, `neg-cron-py`, and `neg-no-proxy` were printed purely as `[INFO]` inventory items (zero `IsDangerous` alarm), yet matched `manifest.json` regexes on raw text output.

---

## 2. False Negatives (Missed Detections) — Root Cause, Trade-Offs & Speed Impact

### 2.1 Process Environment Own-UID Regression (`env-leaky-svc`)
- **Gap:** `talaria-leaky-svc` (run under `tester` UID `1000` with `DB_PASSWORD` / `AWS_SECRET_ACCESS_KEY`) was detected by the Oct 9 binary and missed by `8195920`.
- **Root Cause:** `scanners/proc_env.go:50,63-65` (`shouldSkipOwnProcess`) skips processes where `userCtx.UID != 0 && p.UID == userCtx.UID`. In a standard Linux environment, `/proc/<pid>/environ` is `0400` owned by the process UID, so an unprivileged user can *only* read their own UID's `/proc/<pid>/environ` (plus rare `prctl(PR_SET_DUMPABLE)` or custom cases). Skipping `p.UID == userCtx.UID` suppresses nearly all unprivileged `/proc/<pid>/environ` findings—even for long-running service/app processes or container workloads running under the current UID.
- **How to Fix:** Either remove the `p.UID == userCtx.UID` skip (or downgrade self-UID findings to `MEDIUM`/`INFO` "self-process credential exposure / credential-harvesting target" while keeping cross-UID findings `CRITICAL`), instead of silently dropping them.
- **FP / FN Trade-Off:**
  - *FN reduction:* Recovers `env-leaky-svc` and Chain 30 (`ProcessEnvironmentCredentialLeak`).
  - *FP risk:* **Low** (`<1–2` extra findings on typical desktops), because `isSensitiveEnvKey` + `isFalsePositiveEnvValue` already exclude benign env vars (`DBUS_SESSION_BUS_ADDRESS`, `COLORTERM`, `SECRET_FILE`, placeholders). Any benign developer shell exporting `GITHUB_TOKEN` or `AWS_SECRET_ACCESS_KEY` in its own environment *is* a legitimate secret-exposure risk if another session/process shares the UID, though separating self-UID as `MEDIUM` avoids inflating `CRITICAL` escalation alarms.
- **Speed Impact:** **Zero** (`<0.1 ms` — `/proc` is already read once into `ProcSnapshot`).

### 2.2 Credentials & Cloud Secrets (`cred-sql-backup`, `cred-wg-key`, `cloud-gcp`, `cloud-userdata`)
- **Root Causes (`scanners/secrets.go`, `cmd/dispatch_helpers.go`, `scanners/cloud_meta.go`):**
  1. `cred-sql-backup` (`/var/backups/db_dump.sql.bak`): `.sql` / `.bak` / `.dump` are absent from `matchCriticalPattern`/`matchMediumPattern`. In Tier 3 (`scanGenericContent`, `secrets.go:567`), only the first 300 lines are scanned, SQL `--` comments are not parsed as comments/metadata, `assignmentRegex` requires `password|secret|...` (missing `connection: mysql://user:pass@host`), and `gitCredRegex` only matches `https?://` (not `mysql://`, `postgres://`, `redis://`, `mongodb://`).
  2. `cred-wg-key` (`/etc/wireguard/wg0.conf`): No WireGuard filename pattern (`wg*.conf`), `privateKeyRegex` only matches PEM `-----BEGIN ...` headers (not base64 `PrivateKey = ...`), and `assignmentRegex` omits `privatekey` / `private_key` / `presharedkey`.
  3. `cloud-gcp` (`~/.config/gcloud/application_default_credentials.json`): Missing `application_default_credentials.json` / `/.config/gcloud` suffix pattern; `privateKeyRegex` (`secrets.go:106`) matches `RSA|DSA|EC|PGP|OPENSSH` but misses PKCS#8 `-----BEGIN PRIVATE KEY-----` used in GCP service-account JSON.
  4. `cloud-userdata` (`/var/lib/cloud/instance/user-data.txt`): `/var/lib/cloud` is missing from `SecretsTargetPaths()` (`cmd/dispatch_helpers.go:84-99`) and `scanners/cloud_meta.go`, and cloud-init YAML/directives (`chpasswd`, `plain_text_passwd`, `ssh_authorized_keys`) are not matched.
- **How to Fix:**
  - Add `application_default_credentials.json` and `wg*.conf` (or `/etc/wireguard/*.conf`) to `matchCriticalPattern` / `cloud_meta.go`.
  - Extend `privateKeyRegex` with `(?:RSA |DSA |EC |PGP |OPENSSH )?PRIVATE KEY`, extend `gitCredRegex` (or add a DB URI regex) for `mysql|postgres|postgresql|mongodb|redis|amqp://user:pass@host`, and add `private[_-]?key|preshared[_-]?key` to `assignmentRegex`.
  - Add `/var/lib/cloud/instance/user-data.txt` (direct `os.Stat` / `os.Open`, not recursive walk) to `cloud_meta.go` or `SecretsTargetPaths()`.
- **FP / FN Trade-Off:**
  - *FN reduction:* Closes 4 TPs (`cred-sql-backup`, `cred-wg-key`, `cloud-gcp`, `cloud-userdata`) and boosts Chains 34 & 36.
  - *FP risk:* **Low-Medium** if done carefully. Adding generic `.sql`/`.bak` to *filename-only* Tier 1 would cause massive FPs on harmless backup files; instead, keep `.sql`/`.bak` content-verified (Tier 3 URI/credential match only). Matching `PRIVATE KEY` PEM headers has near-zero FP. Adding `private_key` to `assignmentRegex` requires filtering placeholder/boolean/file-path values (`private_key_path`, `use_private_key=true`, `null`, etc.) via `isFalsePositiveEnvValue` / suffix exclusions.
- **Speed Impact:** **Negligible (`+2–10 ms`)** — adding 2 pre-compiled regexes on already-opened Tier 3 files and 1–2 direct `os.Stat` checks (`/var/lib/cloud/instance/user-data.txt`) adds no extra directory walks.

### 2.3 Sudo Parsing & Exit-Code Handling (`sudo-find`, `sudo-less-setenv`, `sudo-docker`, `sudo-kubectl`, `sudo-ttytickets`, `sudo-timeout`)
- **Root Causes (`scanners/sudo.go`, `cmd/modules_credentials.go`):**
  1. Even when `/etc/sudoers.d` is valid (`0750`), `scanners/sudo.go:178-184` (`checkSudoDanger`) only inspects `parts[0]` of `strings.Fields(command)` and does not strip trailing commas. On standard `sudo -l` multi-command lines such as `(root) NOPASSWD: /usr/bin/find, /usr/bin/python3`, `parts[0]` is `"/usr/bin/find,"` (`filepath.Base` -> `"find,"`), missing both `find` (trailing comma) and `python3` (`parts[1]`).
  2. `parseSudoCommandLine` (`sudo.go:124-126`) strips `NOPASSWD:` before `SETENV:`, so `SETENV: NOPASSWD: /usr/bin/less` (the actual `sudo -l` tag order when `SETENV:` precedes `NOPASSWD:`) leaves `"NOPASSWD: /usr/bin/less"` in `cmdEntry`, causing `parts[0]` to be `"NOPASSWD:"` instead of `"/usr/bin/less"`. It also fails to strip `PASSWD:`.
  3. `CriticalSudoCommands` / `ConditionalSudoCommands` miss `less`/`more`/`man`/`vi` (with or without `SETENV`), and `execSudoList` discards stdout whenever `sudo` exits non-zero (e.g., partial listing with a stderr warning).
  4. Neither `sudo.go` nor `sudo_token.go` checks readable `/etc/sudoers.d/*` or `sudo -l` `Defaults` output for `!tty_tickets` or large `timestamp_timeout`.
- **How to Fix:** Split `cmdEntry` on `,` (checking every command in a comma-separated rule), strip tags (`NOPASSWD:`, `SETENV:`, `PASSWD:`, `NOEXEC:`, `EXEC:`) in a loop until none remain, parse `Defaults` lines in `sudo -l` (and readable `/etc/sudoers.d/*` files) for `!tty_tickets` / `timestamp_timeout`, and evaluate `SETENV` + pager/editor commands (`less`, `more`, `man`) as dangerous.
- **FP / FN Trade-Off:**
  - *FN reduction:* Fixes multi-command `sudo -l` lines (`find`, `python3`, `docker`, `kubectl`), `SETENV: NOPASSWD:` tag ordering, and Chain 47 (`!tty_tickets`, `timestamp_timeout`).
  - *FP risk:* **Very Low** (`~0%`). Stripping trailing commas and tags in a loop makes command matching strictly more accurate. Note that in the current `testbed`, `/etc/sudoers.d` is intentionally `0777`, which makes the OS `sudo` binary itself refuse to read `90-tester-lab`; in real hosts (or if `sudoers.d` is `0750`), fixing `sudo.go` resolves all 6 entries.
- **Speed Impact:** **Zero** (`<1 ms` in-memory string parsing; optional `os.ReadDir("/etc/sudoers.d")` adds `<1 ms`).

### 2.4 Critical File Permissions, `/etc/ld.so.preload` & World-Writable Targets (`ld-preload`, `perm-shadow-bak`, `perm-sudoers-bak`, `ww-root-file`, `ww-dir-nosticky`)
- **Root Causes (`scanners/ld_nss.go`, `scanners/filepermissions.go`, `scanners/writeable.go`):**
  1. `ld-preload`: Neither `scanners/ld_nss.go`, `filepermissions.go:CriticalFiles`, nor `writeable.go:writeableSensitiveRootFiles` includes `/etc/ld.so.preload`. Because an empty `0666` `/etc/ld.so.preload` is non-executable (`0111` unset), `writeable.go:138-169` (`classifyWritableRootFile`) returns `IsDangerous: false` and discards it.
  2. `perm-shadow-bak`, `perm-sudoers-bak`: `CriticalFiles` (`filepermissions.go:17-30`) only checks `/etc/shadow` and `/etc/sudoers` (not `.bak`, `-`, `.old`, `~` backups).
  3. `ww-root-file`: `writeable.go:138-169` discards any non-executable root-owned world-writable file outside its 5-file `writeableSensitiveRootFiles` list and `/etc/sudoers.d/`.
  4. `ww-dir-nosticky`: `filepermissions.go` only checks 5 hardcoded dirs (`/tmp`, `/var/tmp`, `/dev/shm`, `/var/run`, `/opt`) for missing sticky bits; `writeable.go` never checks `info.IsDir()` + `os.ModeSticky == 0` during its filesystem walk.
- **How to Fix:**
  - Add `/etc/ld.so.preload` to `ld_nss.go` (and `writeableSensitiveRootFiles` in `writeable.go`).
  - In `filepermissions.go`, `filepath.Glob("/etc/shadow*")` and `filepath.Glob("/etc/sudoers*")` (filtering regular files, excluding `sudoers.d`) catches `.bak`, `-`, `.old` backups cleanly.
  - For `ww-root-file`: flag world-writable root-owned files under `/etc/` (e.g., `strings.HasPrefix(path, "/etc/")`) as `HIGH`/`CRITICAL` even when non-executable (`0666`), while keeping random non-`/etc` data files suppressed unless writable under sensitive paths.
  - For `ww-dir-nosticky`: in `writeable.go`, check `info.IsDir()` for world-writable (`0002`) directories missing `os.ModeSticky` (excluding `/proc`, `/sys`, `/dev` and symlink targets).
- **FP / FN Trade-Off:**
  - *FN reduction:* Closes all 5 TPs and unlocks Chain 3 (`/etc/ld.so.preload`) + Chain 13 (`CriticalFilePermissionsChain`).
  - *FP risk:* **Low** for `/etc/ld.so.preload`, `/etc/shadow*`, `/etc/sudoers*`, and `/etc/*` world-writable files (legitimate hardened Linux hosts have zero `0666` files under `/etc`). **Low-Medium** for `ww-dir-nosticky` unless virtual/runtime mounts (`/proc`, `/sys`, `/dev`, `/dev/mqueue`, container overlay scratch dirs, and `/tmp/.X11-unix` if sticky-checked) are excluded cleanly.
- **Speed Impact:** **Negligible (`+1–5 ms`)** — `/etc/ld.so.preload` + 2 `/etc` globs are `<1 ms`, and `writeable.go` already stats every walked entry, so checking `info.IsDir()` + `ModeSticky` adds zero extra syscalls.

### 2.5 Python Virtual Environments (`py-venv-activate`, `py-venv-link`, `py-venv-lib64`, `py-standalone`)
- **Root Cause (`scanners/venv_wrap.go:116-192`):** `auditVenvBaseDir` only reads **1 level** beneath `/opt`, `/var/www`, `/usr/local`, `/srv`, so `/opt/venvs/app*` (depth 2) and `/opt/pylab/standalone/site-packages` (nested custom dir name) are never visited.
- **How to Fix:** Bound `auditVenvBaseDir` recursion to **depth 3** (with `(dev, ino)` cycle deduplication and `ShouldIgnore`/`.git`/`node_modules` pruning) and recognize any nested `site-packages` / `dist-packages` directory regardless of parent folder name (`standalone`, `app`, etc.).
- **FP / FN Trade-Off:**
  - *FN reduction:* Closes all 4 Python venv/site-packages FNs (`py-venv-activate`, `py-venv-link`, `py-venv-lib64`, `py-standalone`) and boosts Chains 35 & 38 to `100%`.
  - *FP risk:* **Very Low** (`~0%`) — only directories writable by `userCtx` (excluding `userCtx`'s own home dir) are flagged; normal root-owned `0755` venvs remain clean.
- **Speed Impact:** **Low (`+5–30 ms` on typical hosts; `+50–150 ms` if `/opt` or `/var/www` contains large `node_modules`/source trees)** — mitigated by pruning `node_modules`, `.git`, `__pycache__`, `vendor`, and stopping descent once a venv (`bin/activate`) or `site-packages` root is found.

### 2.6 Remaining True Scanner Misses (`xinetd-incdir`, `rc-appuser-zsh`, `dbus-open`, `x11-cookie`, `auditd-rules`, `flatpak-global`)
1. **`xinetd-incdir`** (`scanners/xinetd.go:81-105`): `scanXinetdDir` never checks `isXinetdFileWritable(dirInfo, userCtx)` on `xinetdDir` or `includedir` directories themselves.
   - *Fix:* Check directory writability in `scanXinetdDir`.
   - *FP/FN & Speed:* Zero FP risk (root-owned `/etc/xinetd.d` is `0755`); **zero speed loss** (`dirInfo` is already `os.Stat`-ed at line 85).
2. **`rc-appuser-zsh`** (`scanners/shell_rc.go:32-52`): Only scans UID 0's `rootHome` and `/etc/*`, ignoring other login users in `/etc/passwd` (e.g., `/home/appuser/.zshrc`).
   - *Fix:* Optionally audit non-current users' RC files in `CachedSystemUsers()` (skipping `userCtx.UID` and `nologin`/`false` shells) for `canWrite`.
   - *FP/FN & Speed:* Near-zero FP risk (`0644`/`0600` peer RC files are skipped; `tester`'s own `.bashrc` is skipped); **`+1–3 ms`** (`os.Lstat` on ~5–20 home RC paths).
3. **`dbus-open`** (`scanners/container.go:366-414`, `cmd/modules_runtime_env.go:286-288`): Non-wildcard `<allow own="..."/>` / `<allow send_destination="..."/>` in `/etc/dbus-1/system.d` defaults to `RiskLevel = "INFO"` when the service is not currently running and is dropped by `runDBusModule`.
   - *Fix:* Flag custom non-default-deny policies (`allow own=` or `allow send_destination=` inside `<policy context="default">` for non-allowlisted services) as `MEDIUM`/`HIGH` even if the service is stopped (on-demand D-Bus activation can start it as root).
   - *FP/FN & Speed:* **Moderate FP risk** if standard distro D-Bus configs in `/usr/share/dbus-1/system.d` use `<policy context="default"><allow send_destination="..."/></policy>` for benign desktop/system interfaces (e.g., `NetworkManager`, `Avahi`, `BlueZ`); requires an accurate distro-safe service/method allowlist or restricting `context="default"` `allow own=` / unauthenticated method calls without `send_interface` restriction. **Zero speed loss**.
4. **`x11-cookie`** (`scanners/xauthority.go:22-24`): Exits immediately if `/tmp/.X11-unix` is absent, even when `DISPLAY` / `XAUTHORITY` is set and another user's `.Xauthority` is world-readable.
   - *Fix:* If `/tmp/.X11-unix` is missing, still audit readable foreign `.Xauthority` files (or `$XAUTHORITY`) as `HIGH` (or `CRITICAL` when `DISPLAY` is set / `/tmp/.X11-unix` exists).
   - *FP/FN & Speed:* Near-zero FP risk (`0600` `.Xauthority` and current user's `.Xauthority` are already skipped); **`+1 ms`**.
5. **`auditd-rules`** (`scanners/auditd.go:19-57`): Skips `/etc/audit/rules.d` when `auditd` isn't running and never checks rule file writability or `-e 0` / `-D` tampering rules.
   - *Fix:* Independently audit `/etc/audit/rules.d/*.rules` and `/etc/audit/audit.rules` for `userCtx.CanWrite` and `-e 0` / `-D` even when `auditd` is stopped.
   - *FP/FN & Speed:* Zero FP risk; **`+1–2 ms`**.
6. **`flatpak-global`** (`scanners/snap_audit.go`, `scanners/packages.go`): Never reads `/var/lib/flatpak/overrides/global` (and `/var/lib/flatpak` is in `GlobalIgnoreDirs`).
   - *Fix:* Direct `os.Stat` + `newLineScanner` check on `/var/lib/flatpak/overrides/global` (checking `userCtx.CanWrite` and dangerous `filesystems=host` overrides).
   - *FP/FN & Speed:* Zero FP risk; **`<1 ms`** (single file stat/open, no `/var/lib/flatpak` walk).

---

## 3. False Positives & Soft Controls — Root Cause, Remediation & FN Risk

### 3.1 `secrets.go` Tier-1 Filename & Ownership Blind Spots (`5` Strict FPs + `1` Soft Control)
Flagged as **`[CRITICAL]`** (`neg-idrsa-txt`, `neg-hist-bash`, `neg-hist-zsh`, `neg-ssh-own`, `neg-aws-config`) or **`[MEDIUM]`** (`neg-env-example`):
- **Root Causes (`scanners/secrets.go:36-97,178-202`):**
  1. **Zero Ownership Check:** `ScanSecrets("/home")` flags `userCtx`'s *own* `0600` `~/.ssh/id_ed25519` (`neg-ssh-own`), `~/.bash_history` (`neg-hist-bash`), and `~/.aws/config` (`neg-aws-config`) as `[CRITICAL]` privilege-escalation secrets—even though reading your own `0600` files is not escalation.
  2. **Filename-Only Matching Without Content Verification:**
     - `matchCriticalPattern` matches `"id_rsa"` anywhere in filename (`id_rsa.txt` -> `CRITICAL` + 2-step `root` attack graph!).
     - History files (`.bash_history`, `.zsh_history`) are flagged `CRITICAL` by filename alone even when they contain zero secrets (duplicating and contradicting `scanners/history.go`).
     - `/.aws/config` is flagged `CRITICAL` by path suffix even when it only contains `region = us-east-1` (only `/.aws/credentials` or files containing `aws_secret_access_key` hold secrets).
     - `.env.*` unconditionally matches `.env.example` / `.env.sample` (`MEDIUM`).
- **How to Fix:**
  - Skip files owned by `userCtx.UID` (`stat.Uid == uint32(userCtx.UID)`) for personal dotfile/key patterns in `ScanSecrets` (or only check content for Tier 3 secrets if desired, never flagging own `0600` SSH keys / history as `CRITICAL`).
  - For `id_rsa`/`id_ed25519`/`id_ecdsa`/`id_dsa` filename matches: require `-----BEGIN` header (or exact key filename without `.txt`/`.md`/`.doc`/`.bak`-doc extensions) before raising `CRITICAL`.
  - Remove `.bash_history`/`.zsh_history`/`.sh_history` from filename-only `CRITICAL` alerting (leave content inspection to `scanners/history.go`) or require a regex secret match inside them.
  - Remove `/.aws/config` from `matchCriticalPattern` (keep `/.aws/credentials`, and scan `/.aws/config` via Tier 3 content regex for `aws_secret_access_key` / `aws_session_token`).
  - Exclude `.env.example`, `.env.sample`, `.env.template`, `.env.dist` from `matchMediumPattern` (unless Tier 3 finds real high-entropy non-placeholder credentials).
- **FN Risk & Speed Impact:**
  - *FP reduction:* Eliminates **5 strict FPs + 1 soft control** (`-6` noisy findings, eliminating false `root` attack graphs).
  - *FN risk:* **Very Low** — `hist-appuser-bash` and `hist-tester-zsh` are already caught by `scanners/history.go`; `cloud-aws` (`~/.aws/credentials`) remains caught by `/.aws/credentials`. Only non-standard SSH key filenames without PEM headers or real credentials tucked inside `.env.example` / `.aws/config` could be missed if someone stored live keys in an `.example` file (mitigated by keeping Tier 3 content scanning active on `.aws/config`).
  - *Speed impact:* **Slightly faster (`-1–5 ms`)** due to skipping redundant `previewFirstLine` / reporting work on own dotfiles and `.example` files.

### 3.2 `cronjobs.go` & `wildcards.go` Ownership & Writability FPs (`5` Strict FPs)
Flagged as **`[CRITICAL]` / `[HIGH]` / `[MEDIUM]`** (`neg-cron-wild-root`, `neg-cron-wild-ro`, `neg-cron-quoted`, `neg-cron-user`, `neg-unit-user`):
- **Root Causes:**
  1. `neg-cron-wild-root` & `neg-cron-wild-ro`: Both `wildcards.go:277-318` and `cronjobs.go:444-451` set `IsDangerous = true` even when the wildcard working directory is **not** writable (`User writable: false`).
  2. `neg-cron-quoted` (`tar czf ... -C /srv/lab-safe-data -- .`): `cronjobs.go` extracts `.` as a script/target path, evaluates `filepath.Dir(".") == "."`, and checks writability of the scanner's CWD (`/home/tester`)! Also `wildcards.go` matches `*` inside quotes or flags (`--exclude='*.log'`).
  3. `neg-cron-user`: `cronjobs.go:353-357` parses 5-field `/var/spool/cron/crontabs/tester` lines via `parseCronJobOwnerAndCommand` (intended for system `/etc/crontab` where `fields[5]` is username) instead of deriving owner from `filepath.Base(filePath)` (`isUserCrontabPath` is only used for `@special` lines!). And both `cronjobs.go` and `wildcards.go` still flag `IsDangerous = true` even when `jobOwner == userCtx.Username` (no privilege gain).
  4. `neg-unit-user`: `cronjobs.go:594-687` (`ScanSystemdTimers`) and `wildcards.go:126-149` never parse `User=` in `.service` files, so `User=tester` services with `tester`-writable scripts are flagged `CRITICAL` as if they ran as `root`.
- **How to Fix:**
  - Require `isWritable == true` (writable working dir by `userCtx`) before setting `IsDangerous = true` in both `wildcards.go` and `cronjobs.go:detectCronWildcardInjection`.
  - Ignore standalone `.` / `..` relative tokens when extracting cron script targets (`strings.HasPrefix(target, "/")` or resolve relative to `-C <dir>` / `WorkingDirectory`, never relative to Talaria's own CWD!).
  - Derive owner from `filepath.Base(filePath)` for all `/var/spool/cron/...` files (5-field AND `@special`), and parse `User=` in systemd `.service` units (`cronjobs.go`, `wildcards.go`, `writeable.go`, `systemd_overrides.go`); skip/downgrade to `INFO` when the execution user equals `userCtx.Username` (or UID == `userCtx.UID`).
- **FN Risk & Speed Impact:**
  - *FP reduction:* Eliminates **5 strict FPs** (`-5` false `CRITICAL`/`HIGH` alerts).
  - *FN risk:* **Near Zero** — non-writable wildcard dirs and self-owned `tester` jobs cannot escalate privileges. Care must be taken with systemd units where `User=` is set inside an override drop-in `.d/*.conf`, or where `WorkingDirectory=` is omitted (`cron` defaults to target user's home `/root`, which is not writable unless `/root` itself is writable).
  - *Speed impact:* **Zero** (in-memory parsing of files already opened).

### 3.3 `network.go` Loopback DNS Stub Listener FP (`neg-dns-listen`)
- **Root Cause (`scanners/network.go:300-397`):** `classifyProcNetEntry` skips ports `22, 80, 443` only, checks `isLocalhost` only for `127.0.0.1` / `::1` (missing `127.0.0.53` / `127.0.0.0/8`), and grades unknown `uid == 0` listening sockets as `MEDIUM Active Listener`.
- **How to Fix:** Recognize `127.0.0.53:53` (systemd-resolved stub) and `127.0.0.0/8` loopback DNS/stub listeners as `INFO` (or skip `127.0.0.53:53`), while keeping `127.0.0.1:8080` and wildcard `0.0.0.0:4444` / `:::4444` flagged.
- **FP / FN Trade-Off & Speed:** Eliminates `1` FP; zero FN risk on `listen-loopback` (`:8080`) or `listen-wildcard` (`:4444`); **zero speed impact**.

### 3.4 `fileperms_exploit.go` & `FilePermExploitChain` Soft-Control FPs (`rpath-safe`, `benign-suid-abs`)
- **Root Causes:**
  1. `rpath-safe`: `findBinaryRelativeCommands` (`fileperms_exploit.go:223`) checks `strings.Contains(data, cmd+"\x00")` without a leading `\x00` boundary, so `"id\x00"` matches `setuid\x00`, `getuid\x00`, `getpid\x00`, `void\x00` inside normal ELF `.dynstr`/`.strtab` tables!
  2. `benign-suid-abs`: Any SUID root binary outside `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, `/lib`, `/usr/lib` falls into `ExploitMethod = "SUID Root (Non-Standard Path)"` (`fileperms_exploit.go:140-147`) even when it safely calls `/usr/bin/...` via absolute path (`execv`). Then `core/chains_binaries.go:300` unconditionally formats *all* `FilePermExploitResult`s as `"Privileged Binary '...' uses relative calls → ..."`, turning a location warning into a false PATH-hijack claim.
- **How to Fix:**
  - In `findBinaryRelativeCommands`, require a leading delimiter (`"\x00"+cmd+"\x00"` or `"\x00"+cmd+" "` or command-string token boundary) instead of bare `cmd+"\x00"`, and verify the ELF actually imports an execution symbol (`system`, `popen`, `execvp`, `execlp`, `execvpe`) via ELF symbol/dynamic string inspection (or `debug/elf`!) before claiming `PATH Hijacking (Binary Strings)` (which also protects `benign-printf`!).
  - In `core/chains_binaries.go:300`, distinguish `"SUID Root (Non-Standard Path)"` from `"PATH Hijacking ..."` so non-standard-path SUIDs without relative commands are not falsely described as `"uses relative calls"`.
- **FP / FN Trade-Off & Speed Impact:**
  - *FP reduction:* Eliminates both soft-control FPs (`rpath-safe` false `id` hijack, `benign-suid-abs` false relative-call alert) and hardens against `printf`-only decoys.
  - *FN risk:* **Very Low** — real SUID `system("ps aux")` / `execvp("ps")` binaries still contain `\x00ps aux\x00` or `\x00ps\x00` AND import `system`/`execvp` in `.dynsym` (Wait: stripped static binaries lack `.dynsym`, so check `exec` import gating only on dynamically linked ELFs `elf.File.DynamicSymbols()` or keep `\x00cmd\x00` / `\x00cmd ` boundary check for stripped/static binaries!).
  - *Speed impact:* **`+1–5 ms` total** (parsing `debug/elf` headers on the small set of custom SUID binaries found outside `/usr/bin`, `/bin`).

---

## 4. Consolidated Remediation & Trade-Off Matrix

| Remediation Area | FNs Fixed | FPs Removed | New FP Risk | New FN Risk | Estimated Speed Impact |
|---|---:|---:|---|---|---|
| `secrets.go` ownership + content checks (`id_rsa`, history, `.aws/config`, `.env.example`, DB URI, `PrivateKey`, PKCS#8, `/var/lib/cloud`) | +4 | -5 strict, -1 soft | Low (content-gated) | Very Low | `+0–5 ms` (net neutral) |
| `cronjobs.go` & `wildcards.go` (`User=`, spool owner, writable dir check, ignore `.`) | 0 | -5 strict | Zero | Near Zero (check drop-ins) | `0 ms` (in-memory) |
| `filepermissions.go` / `writeable.go` / `ld_nss.go` (`ld.so.preload`, `shadow*`/`sudoers*` globs, `/etc/*` `0666`, `ww-dir-nosticky`) | +5 | 0 | Low–Med (prune virtual fs for sticky dirs) | Zero | `+1–5 ms` |
| `venv_wrap.go` depth-3 traversal + nested `site-packages`/`standalone` | +4 | 0 | Very Low | Zero | `+5–30 ms` (pruned) |
| `sudo.go` comma-split, tag loop, `Defaults` / `SETENV` + pager | +2..6* | 0 | Very Low | Zero | `<1 ms` |
| `proc_env.go` don't drop self-UID (downgrade self-UID to `MEDIUM`) | +1 | 0 | Low (`<2` self-env items) | Zero | `0 ms` |
| `fileperms_exploit.go` `\x00cmd\x00` boundary + `chains_binaries.go` message split | 0 | -2 soft | Zero | Very Low (keep stripped fallback) | `+1–5 ms` |
| `xinetd` dir check, `shell_rc` peer RCs, `xauthority` fallback, `auditd` rules, `flatpak` override, `network` `127.0.0.53`, `dbus` | +6 | -1 strict | Low (`dbus` needs allowlist) | Zero | `+2–6 ms` |
| `[INFO]` noise suppression in `--audit` / `--ctf` or `-q` filtering | 0 | (-6 harness `[INFO]`) | Zero | Low (keep `--ctf` verbose if desired) | `0 ms` |

*\*Note: `sudo-*` entries require `/etc/sudoers.d` not to be `0777` in the container for `sudo -l` itself to succeed.*

---

## 5. Bottom-Line Assessment

- **Total Wall-Clock Speed Cost of Fixing All Real Gaps:** **~`+10 ms` to `+45 ms`** total across an entire host scan (well within Talaria's ~1.2s lab budget), because nearly all fixes operate on already-opened file streams, already-statted entries, or single targeted paths (`/etc/ld.so.preload`, `/var/lib/flatpak/overrides/global`, `/var/lib/cloud/instance/user-data.txt`), with only `venv_wrap.go` depth-3 traversal adding bounded directory reads.
- **Projected Black-Box Accuracy After Remediations (on `testbed`):**
  - Fixing the `11` genuine strict FPs + `2` soft-control FPs drops strict FPR from **`22.8%` (`18/79`) down to `~8.9%` (`7/79`, where 6 are `[INFO]` lines and 1 is a harness `:22` regex collision)** — i.e., **~`0–1%` true false-alarm rate**.
  - Fixing the `20` non-container-blocked scanner FNs raises true Recall from **`82.5%` (`137/166`) into the `94%–96%` range**.
