package testutil

import (
	"talaria/models"
	"talaria/scanners"
)

func populateSystemExtra(r *models.ScanReport) {
	r.AtJobs = []scanners.AtJobResult{{
		Path: "/var/spool/cron/atjobs/a0000101", RiskLevel: "CRITICAL",
		Reason: "Writable at daemon job script owned by root", ExploitHint: "echo 'chmod +s /bin/bash' >> /var/spool/cron/atjobs/a0000101",
		Remediation: "chmod 0700 /var/spool/cron/atjobs", ComplianceTag: "CIS-5.1.7", IsDangerous: true,
	}}
	r.Logrotate = []scanners.LogrotateResult{{
		ConfigPath: "/etc/logrotate.d/app", IsWritable: true, PostrotatePaths: []string{"/usr/local/bin/rotate.sh"},
		RiskLevel: "CRITICAL", Reason: "Writable logrotate configuration", Remediation: "chmod 0644 /etc/logrotate.d/app", ComplianceTag: "CIS-4.3",
	}}
	r.EnvFileResults = []scanners.EnvFileResult{{
		ServiceFile: "/etc/systemd/system/app.service", ServiceName: "app.service", EnvFilePath: "/etc/default/app",
		IsWritable: true, InjectionType: "LD_PRELOAD", RiskLevel: "CRITICAL",
		Reason: "Writable systemd EnvironmentFile", Remediation: "chmod 0640 /etc/default/app", ComplianceTag: "CIS-5.1.8",
	}}
	r.Xinetd = []scanners.XinetdResult{{
		ConfigFile: "/etc/xinetd.d/backdoor", ServiceName: "backdoor", ServerBinary: "/usr/local/bin/srv",
		RiskLevel: "CRITICAL", Reason: "Xinetd service executes writable server binary as root",
		ExploitHint: "cp /bin/sh /usr/local/bin/srv", Remediation: "Disable service or chmod 0755 /usr/local/bin/srv", ComplianceTag: "CIS-2.1.1", IsDangerous: true,
	}}
	r.UdevResults = []scanners.UdevResult{{
		Path: "/usr/local/bin/usb-hook.sh", RuleFile: "/etc/udev/rules.d/99-usb.rules", Directive: "RUN+=\"/usr/local/bin/usb-hook.sh\"",
		RiskLevel: "CRITICAL", Reason: "Udev RUN target is writable", ExploitHint: "udevadm trigger",
		Remediation: "chmod 0755 /usr/local/bin/usb-hook.sh", ComplianceTag: "CIS-1.1.22", IsDangerous: true,
	}}
	r.AuditdResults = []scanners.AuditdResult{{
		DaemonName: "auditd", Status: "inactive", RuleCount: 0, RiskLevel: "MEDIUM",
		Reason: "Auditd daemon is inactive with zero rules loaded", ExploitHint: "Unmonitored execution",
		Remediation: "systemctl enable --now auditd", ComplianceTag: "CIS-4.1.1", IsDangerous: true,
	}}
	r.PolkitRules = []scanners.PolkitRuleResult{{
		FilePath: "/etc/polkit-1/rules.d/10-admin.rules", Action: "*", Authorized: "polkit.Result.YES",
		IsDangerous: true, Reason: "Polkit rule grants unconditional YES to all actions",
		Remediation: "Restrict polkit rule subject group", ComplianceTag: "CIS-5.3.1",
	}}
	r.Processes = []scanners.ProcessResult{{
		PID: 1042, User: "root", UID: 0, Command: "/usr/local/bin/backup.sh --token=secret123",
		IsDangerous: true, Reason: "Root process running from writable binary path", EnvSecrets: []string{"AWS_SECRET_ACCESS_KEY=AKIA123"},
	}}
	r.PtraceScope = &scanners.PtraceScopeResult{
		Scope: 0, IsDangerous: true, Reason: "kernel.yama.ptrace_scope is 0 (classic ptrace permissions)",
	}
	r.Vulnerabilities = []scanners.VersionInfo{{
		Software: "Kernel", Version: "5.15.0", FullOutput: "Linux 5.15.0-generic", IsDangerous: true,
		Remediation: "Upgrade kernel", ComplianceTag: "CIS-1.8",
		Vulnerabilities: []scanners.KernelVulnerability{
			{
				CVE: "CVE-2022-0847", Name: "DirtyPipe", Description: "Arbitrary pipe page overwrite",
				MinVersion: [3]int{5, 8, 0}, MaxVersion: [3]int{5, 16, 10},
				FixedIn: map[string]string{"ubuntu": "5.15.0-25"}, IsCritical: true,
				ExploitHint: "dirtypipe /usr/bin/su", PatchStatus: "unpatched", Confidence: "high",
				Severity: "CRITICAL", Remediation: "Update kernel >= 5.16.11", ComplianceTag: "CIS-1.8",
			},
			{
				CVE: "CVE-2021-3156", Name: "Baron Samedit", Description: "Sudo heap overflow",
				MinVersion: [3]int{1, 8, 2}, MaxVersion: [3]int{1, 9, 5},
				IsCritical: true, PatchStatus: "likely_patched", Severity: "MEDIUM",
			},
		},
	}}
	r.KernelConfig = []scanners.KernelConfigResult{{
		ConfigKey: "CONFIG_STRICT_DEVMEM", Value: "n", RiskLevel: "HIGH", IsDangerous: true,
		Reason: "Unrestricted /dev/mem access enabled", Remediation: "Enable CONFIG_STRICT_DEVMEM=y", ComplianceTag: "CIS-1.5.1",
	}}
	r.SysctlResults = []scanners.SysctlResult{{
		Key: "kernel.unprivileged_userns_clone", CurrentValue: "1", ExpectedVal: "0", RiskLevel: "HIGH",
		Reason: "Unprivileged user namespaces enabled", ExploitHint: "unshare -U -r",
		Remediation: "sysctl -w kernel.unprivileged_userns_clone=0", ComplianceTag: "CIS-1.5.4", IsDangerous: true,
	}}
	r.LDNSSResults = []scanners.LDNSSResult{{
		Path: "/etc/ld.so.conf.d/custom.conf", RiskLevel: "CRITICAL", Reason: "Writable dynamic linker search path",
		ExploitHint: "ldconfig", Remediation: "chmod 0755 /usr/local/custom/lib", ComplianceTag: "CIS-1.5.3", IsDangerous: true,
	}}
	r.ModprobeResults = []scanners.ModprobeResult{{
		Path: "/etc/modprobe.d/custom.conf", Directive: "install dummy /tmp/pwn.sh", RiskLevel: "CRITICAL",
		Reason: "Modprobe install hook executes writable script", ExploitHint: "modprobe dummy",
		Remediation: "chmod 0644 /etc/modprobe.d/custom.conf", ComplianceTag: "CIS-1.1.1", IsDangerous: true,
	}}
}

func populateNetwork(r *models.ScanReport) {
	r.NetworkConnections = []scanners.NetworkConnectionResult{{
		Protocol: "tcp", LocalAddr: "127.0.0.1", LocalPort: 6379, RemoteAddr: "0.0.0.0", RemotePort: 0,
		State: "LISTEN", PID: 1042, ProcessName: "redis-server", IsDangerous: true, RiskLevel: "HIGH",
		Reason: "Internal loopback listener running as root", Remediation: "Bind with authentication", ComplianceTag: "CIS-2.2.1",
	}}
	r.NFSExports = []scanners.NFSExportResult{{
		Path: "/srv/nfs", ExportedTo: "*", Options: "rw,sync,no_root_squash",
		HasNoRootSquash: true, IsWritable: true, IsDangerous: true, RiskSummary: "CRITICAL",
		Remediation: "Replace no_root_squash with root_squash in /etc/exports", ComplianceTag: "CIS-2.2.7",
	}}
	r.Sockets = []scanners.SocketResult{{
		Path: "/var/run/custom.sock", Owner: "root", OwnerUID: 0, Permissions: "srwxrwxrwx",
		IsWritable: true, IsDangerous: true, Service: "customd",
		Remediation: "chmod 0660 /var/run/custom.sock", ComplianceTag: "CIS-2.2.1",
	}}
	r.CloudMetaResults = []scanners.CloudMetaResult{{
		Provider: "Kubernetes", Path: "/var/run/secrets/kubernetes.io/serviceaccount/token",
		RiskLevel: "CRITICAL", Reason: "Readable Kubernetes service account token",
		TokenSnippet: "eyJhbGciOiJSUzI1NiIs...", ExploitHint: "kubectl --token=$(cat token) auth can-i --list",
		Remediation: "Set automountServiceAccountToken: false", ComplianceTag: "CIS-K8S-5.1.6", IsDangerous: true,
	}}
}

func populateCredentials(r *models.ScanReport) {
	r.Secrets = []scanners.SensitiveFileResult{{
		Path: "/home/tester/.aws/credentials", Type: "AWS Credentials", RiskLevel: "CRITICAL",
		Remediation: "chmod 0600 /home/tester/.aws/credentials", ComplianceTag: "CIS-6.2.10",
	}}
	r.SecretContent = []scanners.SensitiveContentResult{{
		Path: "/var/www/html/.env", Snippet: "DB_PASSWORD=supersecret",
		Remediation: "Move secrets to secret manager", ComplianceTag: "CIS-6.2.10",
	}}
	r.SudoPrivileges = []scanners.SudoPrivilegeResult{{
		Command: "(ALL) NOPASSWD: /usr/bin/vim", RunAs: "root", NoPassword: true, IsDangerous: true,
		HasLDPreload: true, RiskLevel: "CRITICAL", Reason: "NOPASSWD GTFOBins sudo rule with LD_PRELOAD",
		Remediation: "Remove NOPASSWD:/usr/bin/vim from sudoers", ComplianceTag: "CIS-5.3.3",
	}}
	r.SudoTokens = []scanners.SudoTokenResult{{
		Vector: "PtraceTTY", Path: "/run/sudo/ts/tester", RiskLevel: "CRITICAL", IsDangerous: true,
		Reason: "Active sudo timestamp ticket with ptrace_scope=0", ExploitHint: "sudo_inject",
		Remediation: "Set timestamp_timeout=0 and ptrace_scope=1", ComplianceTag: "CIS-5.3.6",
	}}
	r.SudoersDropin = []scanners.SudoersDropinResult{{
		Path: "/etc/sudoers.d/90-cloud-init-users", RiskLevel: "CRITICAL", Reason: "Writable sudoers drop-in file",
		ExploitHint: "echo 'tester ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/90-cloud-init-users",
		Remediation: "chmod 0440 /etc/sudoers.d/90-cloud-init-users", ComplianceTag: "CIS-5.3.2", IsDangerous: true,
	}}
	r.SSHKeys = []scanners.SSHKeyResult{{
		Path: "/root/.ssh/authorized_keys", Type: "WritableAuthorizedKeys", TargetUser: "root",
		IsDangerous: true, Reason: "Root authorized_keys is world-writable", Preview: "ssh-ed25519 AAAA...",
		Remediation: "chmod 0600 /root/.ssh/authorized_keys", ComplianceTag: "CIS-5.2.1",
	}}
	r.HistorySecrets = []scanners.HistorySecretResult{{
		User: "tester", HistoryFile: "/home/tester/.bash_history", LineNumber: 12,
		Command: "mysql -u root -pMyRootPass123", RiskLevel: "HIGH", Reason: "Inline password in shell history",
		Remediation: "Clear ~/.bash_history and use config files", ComplianceTag: "CIS-6.2.10",
	}}
	r.PAMResults = []scanners.PAMResult{{
		Path: "/etc/pam.d/common-auth", Type: "pam_exec", RiskLevel: "CRITICAL",
		Reason: "pam_exec invokes writable script /usr/local/bin/auth.sh", ExploitHint: "su -",
		Remediation: "chmod 0755 /usr/local/bin/auth.sh", ComplianceTag: "CIS-5.4.1", IsDangerous: true,
	}}
	r.Groups = []scanners.GroupResult{{
		GroupName: "docker", IsDangerous: true, Reason: "User belongs to root-equivalent docker group",
		ExploitHint: "docker run -v /:/mnt --rm -it alpine chroot /mnt sh",
		Remediation: "gpasswd -d tester docker", ComplianceTag: "CIS-Docker-1.1",
	}}
	r.SessionHijack = []scanners.SessionHijackResult{{
		Path: "/tmp/tmux-0/default", TargetUser: "root", IsDangerous: true,
		Reason: "World-writable root tmux socket", Remediation: "chmod 0700 /tmp/tmux-0", ComplianceTag: "CIS-6.1.10",
	}}
	r.XAuthority = []scanners.XAuthorityResult{{
		Path: "/root/.Xauthority", TargetUser: "root", IsDangerous: true,
		Reason: "Readable root XAuthority cookie file", Remediation: "chmod 0600 /root/.Xauthority", ComplianceTag: "CIS-6.1.10",
	}}
	r.ProcEnvResults = []scanners.ProcEnvResult{{
		PID: 1042, ProcessName: "backup.sh", Key: "AWS_SECRET_ACCESS_KEY", ValueSample: "AKIA...99",
		RiskLevel: "CRITICAL", Reason: "Secret exposed in /proc/1042/environ", ExploitHint: "strings /proc/1042/environ",
		Remediation: "Pass secrets via files with 0400 mode", ComplianceTag: "CIS-6.2.10", IsDangerous: true,
	}}
	r.ShellRC = []scanners.ShellRCResult{{
		Path: "/root/.bashrc", RiskLevel: "CRITICAL", Reason: "Root .bashrc sources writable /opt/env.sh",
		ExploitHint: "echo 'chmod +s /bin/bash' >> /opt/env.sh", Remediation: "chmod 0644 /opt/env.sh", ComplianceTag: "CIS-6.2.8", IsDangerous: true,
	}}
}

func populateContainers(r *models.ScanReport) {
	r.ContainerEscape = []scanners.ContainerEscapeResult{{
		Vector: "PrivilegedContainer", IsDangerous: true, Reason: "Container running with CAP_SYS_ADMIN and host /dev",
		Remediation: "Drop --privileged flag", ComplianceTag: "CIS-Docker-5.4",
	}}
	r.DBusPolicy = []scanners.DBusPolicyResult{{
		ConfigFile: "/etc/dbus-1/system.d/org.custom.conf", ServiceName: "org.custom.Admin",
		RiskLevel: "CRITICAL", IsDangerous: true, ServiceRunning: true,
		AllowRules:  []string{"<allow send_destination=\"org.custom.Admin\"/>"},
		ExploitHint: "dbus-send --system --dest=org.custom.Admin", CVENote: "Unrestricted D-Bus allow rule",
		Reason:      "Wildcard D-Bus policy allows any local user to invoke root methods",
		Remediation: "Restrict D-Bus policy context to root", ComplianceTag: "CIS-2.2.1",
	}}
	r.SubUIDResults = []scanners.SubUIDResult{{
		Type: "subuid", TargetUser: "tester", StartID: 100000, Count: 65536, RiskLevel: "MEDIUM",
		Reason: "Subordinate UID range delegated to user", ExploitHint: "newuidmap",
		Remediation: "Remove entry from /etc/subuid if unused", ComplianceTag: "CIS-5.4.4", IsDangerous: true,
	}}
	r.SnapAudit = []scanners.SnapAuditResult{{
		Path: "/usr/lib/snapd/snap-confine", Binary: "snap-confine", Version: "2.54.2",
		RiskLevel: "CRITICAL", Reason: "SUID snap-confine vulnerable to CVE-2021-44731",
		CVE: "CVE-2021-44731", ExploitHint: "oh-my-oh-snap", Remediation: "Upgrade snapd >= 2.54.3", ComplianceTag: "CIS-1.8", IsDangerous: true,
	}}
	r.DockerSockets = []scanners.DockerSocketResult{{
		Path: "/var/run/docker.sock", Type: "DockerDaemonSocket", SocketOwnerUID: 0, SocketOwnerGID: 999,
		RiskLevel: "CRITICAL", Reason: "Writable Docker UNIX domain socket",
		ExploitHint: "docker -H unix:///var/run/docker.sock run -v /:/host -it alpine chroot /host sh",
		Remediation: "chmod 0660 /var/run/docker.sock", ComplianceTag: "CIS-Docker-3.16", IsDangerous: true,
	}}
}

func injectEdgeCaseStrings(r *models.ScanReport) {
	r.Secrets = append(r.Secrets,
		scanners.SensitiveFileResult{
			Path: "/tmp/" + EdgeANSI, Type: EdgeControl, RiskLevel: "HIGH",
			Remediation: EdgeUnicode, ComplianceTag: "CIS-EDGE",
		},
		scanners.SensitiveFileResult{
			Path: "/tmp/long_path", Type: EdgeLong10K, RiskLevel: "MEDIUM",
			Remediation: "truncate long strings", ComplianceTag: "CIS-LONG",
		},
	)
}
