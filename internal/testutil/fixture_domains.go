package testutil

import (
	"talaria/models"
	"talaria/scanners"
)

func populateFilesystem(r *models.ScanReport) {
	r.SUID = []scanners.SUIDResult{{
		Path: "/usr/bin/find", IsDangerous: true, Reason: "GTFOBins SUID shell escape",
		WritableLibraryPaths: []string{"/opt/lib"}, ExploitHint: "find . -exec /bin/sh -p \\;",
		Remediation: "chmod u-s /usr/bin/find", ComplianceTag: "CIS-6.1.13",
	}}
	r.SGID = []scanners.SGIDResult{{
		Path: "/usr/bin/wall", OwnerGroup: "shadow", IsDangerous: true,
		Reason: "SGID shadow group binary", ExploitHint: "wall", Remediation: "chmod g-s /usr/bin/wall", ComplianceTag: "CIS-6.1.14",
	}}
	r.Capabilities = []scanners.CapabilityResult{{
		Path: "/usr/bin/python3.10", Capabilities: "cap_setuid+ep", IsDangerous: true,
		ExploitHint: "python3 -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'",
		Remediation: "setcap -r /usr/bin/python3.10", ComplianceTag: "CIS-6.1.15",
	}}
	r.Writeable = []scanners.WriteableResult{{
		Path: "/usr/local/bin/backup.sh", Owner: "root", OwnerUID: 0, CurrentUserOwns: false,
		IsExecutable: true, IsDangerous: true, Type: "script", RiskLevel: "CRITICAL",
		Reason: "World-writable root script", Remediation: "chmod 0755 /usr/local/bin/backup.sh", ComplianceTag: "CIS-6.1.10",
	}}
	r.FilePermissions = []scanners.FilePermissionResult{{
		Path: "/etc/shadow", Permissions: "-rw-rw-rw-", Owner: "root", OwnerUID: 0,
		IsWorldWritable: true, IsWorldReadable: true, CanWrite: true, IsDangerous: true,
		Issue: "World-writable shadow file", Remediation: "chmod 0640 /etc/shadow", ComplianceTag: "CIS-6.1.3",
	}}
	r.FilePermsExploit = []scanners.FilePermExploitResult{{
		Path: "/usr/local/bin/suid_Wrapper", Owner: "root", OwnerUID: 0, Group: "root", GroupGID: 0,
		Permissions: "-rwsr-xr-x", HasSUID: true, IsDangerous: true, ExploitMethod: "PATH Hijack",
		PotentialAttackVector: "Relative binary invocation: service", RelativePathCommands: []string{"service"},
		CurrentUserUID: 1000, Remediation: "Use absolute paths in SUID binary", ComplianceTag: "CIS-6.1.13",
	}}
	r.ELFRPathResults = []scanners.ELFRPathResult{{
		Path: "/usr/local/bin/custom_suid", TagType: "RPATH", Value: "/tmp/lib", RiskLevel: "CRITICAL",
		Reason: "Writable RPATH on SUID binary", ExploitHint: "gcc -shared -o /tmp/lib/libc.so",
		Remediation: "chrpath -d /usr/local/bin/custom_suid", ComplianceTag: "CIS-1.5.3", IsDangerous: true,
	}}
	r.Fstab = []scanners.FstabResult{{
		Device: "/dev/sdb1", MountPoint: "/mnt/shared", FSType: "ext4", Options: "users,exec,suid",
		RiskLevel: "HIGH", Reason: "User-mountable filesystem allows SUID execution",
		ExploitHint: "mount /mnt/shared", Remediation: "Add nosuid,noexec to /etc/fstab", ComplianceTag: "CIS-1.1.15", IsDangerous: true,
	}}
	r.MountResults = []scanners.MountResult{{
		MountPoint: "/dev/shm", FSType: "tmpfs", Options: "rw,relatime", MissingFlag: "noexec,nosuid",
		RiskLevel: "HIGH", Reason: "/dev/shm mounted without noexec/nosuid",
		ExploitHint: "cp /bin/sh /dev/shm/sh", Remediation: "mount -o remount,noexec,nosuid /dev/shm", ComplianceTag: "CIS-1.1.8", IsDangerous: true,
	}}
	r.TmpfilesD = []scanners.TmpfilesResult{{
		Path: "/etc/tmpfiles.d/app.conf", Type: "WritableConfig", LineNumber: 3, Directive: "Z", Target: "/var/run/app",
		RiskLevel: "CRITICAL", Reason: "Writable systemd-tmpfiles drop-in", ExploitHint: "echo 'f /etc/sudoers.d/pwn 0440 root root - ALL ALL=(ALL) NOPASSWD:ALL' >> /etc/tmpfiles.d/app.conf",
		Remediation: "chmod 0644 /etc/tmpfiles.d/app.conf", ComplianceTag: "CIS-5.1.8", IsDangerous: true,
	}}
	r.PATHHijack = []scanners.PATHHijackResult{{
		Directory: "/usr/local/games", IsWriteable: true, IsDangerous: true,
		Reason: "Writable directory in system PATH", Remediation: "chmod 0755 /usr/local/games", ComplianceTag: "CIS-6.2.6",
	}}
	r.Wildcards = []scanners.WildcardResult{{
		SourceFile: "/etc/crontab", ScriptPath: "/usr/local/bin/archive.sh", Command: "tar czf /tmp/b.tgz *",
		VulnerableCmd: "tar", WorkingDir: "/var/backups", RiskLevel: "CRITICAL", IsWritableDir: true,
		Reason: "Unquoted tar wildcard in writable directory", ExploitHint: "touch '/var/backups/--checkpoint=1'",
		Remediation: "Use './*' in tar command", ComplianceTag: "CIS-5.1.8", IsDangerous: true,
	}}
	r.PythonHijack = []scanners.PythonHijackResult{{
		Type: "WritableSysPath", Path: "/usr/lib/python3/dist-packages", ScriptName: "/opt/cron.py",
		RiskLevel: "CRITICAL", Reason: "Writable Python site-packages directory", ExploitHint: "echo 'import os' > /usr/lib/python3/dist-packages/os_hijack.py",
		Remediation: "chmod 0755 /usr/lib/python3/dist-packages", ComplianceTag: "CIS-6.2.6", IsDangerous: true,
	}}
	r.VenvWrapResults = []scanners.VenvWrapResult{{
		Path: "/opt/venv/bin/activate", TargetType: "VirtualEnv", RiskLevel: "HIGH",
		Reason: "Writable virtualenv activation script used by root", ExploitHint: "echo 'chmod +s /bin/bash' >> /opt/venv/bin/activate",
		Remediation: "chown -R root:root /opt/venv", ComplianceTag: "CIS-6.1.10", IsDangerous: true,
	}}
	r.GitHooks = []scanners.GitHookResult{{
		RepoPath: "/opt/deploy/.git", HookPath: "/opt/deploy/.git/hooks/post-merge", HookName: "post-merge",
		OwnerUID: 0, RiskLevel: "CRITICAL", Reason: "Writable Git hook in root-owned repository",
		ExploitHint: "echo '#!/bin/sh\ncp /bin/sh /tmp/sh && chmod +s /tmp/sh' > /opt/deploy/.git/hooks/post-merge",
		Remediation: "chmod 0755 /opt/deploy/.git/hooks", ComplianceTag: "CIS-6.1.10", IsDangerous: true,
	}}
}

func populateSystem(r *models.ScanReport) {
	r.CronJobs = []scanners.CronJobResult{{
		Owner: "root", Schedule: "* * * * *", Command: "/usr/local/bin/backup.sh",
		IsRootJob: true, IsPrivilegedJob: true, IsDangerous: true, RiskLevel: "CRITICAL",
		Reason: "Root cron job executes writable script", CronFile: "/etc/crontab",
		Remediation: "chmod 0700 /usr/local/bin/backup.sh", ComplianceTag: "CIS-5.1.2",
	}}
	r.CronDirResults = []scanners.CronDirResult{{
		Path: "/etc/cron.d", RiskLevel: "CRITICAL", Reason: "Cron directory is writable by current user",
		ExploitHint: "echo '* * * * * root chmod +s /bin/bash' > /etc/cron.d/pwn",
		Remediation: "chmod 0755 /etc/cron.d", ComplianceTag: "CIS-5.1.3", IsDangerous: true,
	}}
	r.SystemdTimers = []scanners.SystemdTimerResult{{
		Path: "/etc/systemd/system/cleanup.timer", ServiceName: "cleanup.service", IsDangerous: true,
		Reason: "Writable systemd timer unit", Remediation: "chmod 0644 /etc/systemd/system/cleanup.timer", ComplianceTag: "CIS-5.1.8",
	}}
	r.SystemdOverrides = []scanners.SystemdOverrideResult{{
		Path: "/etc/systemd/system/ssh.service.d/override.conf", ServiceName: "ssh.service", Type: "WritableDropIn",
		RiskLevel: "CRITICAL", Reason: "Writable systemd drop-in override", ExploitHint: "Add ExecStartPre=/bin/chmod +s /bin/bash",
		Remediation: "chmod 0644 /etc/systemd/system/ssh.service.d/override.conf", ComplianceTag: "CIS-5.1.8", IsDangerous: true,
	}}
	r.Services = []scanners.ServiceAuditResult{{
		ServiceName: "redis-server", Port: 6379, IsDangerous: true,
		Reason: "Unauthenticated local Redis service running as root", ExploitHint: "redis-cli config set dir /root/.ssh",
		Remediation: "Configure requirepass in redis.conf", ComplianceTag: "CIS-2.2.1",
	}}
	r.Packages = []scanners.PackageAuditResult{{
		Name: "apt-hook", Path: "/etc/apt/apt.conf.d", RiskLevel: "CRITICAL", IsDangerous: true,
		Reason: "Writable APT hook directory", ExploitHint: "echo 'APT::Update::Pre-Invoke {\"chmod +s /bin/bash\";};' > /etc/apt/apt.conf.d/99pwn",
		IsHookDir: true, Remediation: "chmod 0755 /etc/apt/apt.conf.d", ComplianceTag: "CIS-1.2.1",
	}}
	populateSystemExtra(r)
}
