package models

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"talaria/scanners"
)

type structParityPair struct {
	name       string
	modelsVal  any
	scannerVal any
	sampleVal  any
}

func filesystemParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "SUIDResult", modelsVal: SUIDResult{}, scannerVal: scanners.SUIDResult{},
			sampleVal: SUIDResult{Path: "/usr/bin/find", IsDangerous: true, Reason: "GTFOBins", WritableLibraryPaths: []string{"/opt/lib"}, ExploitHint: "find . -exec /bin/sh -p \\;", Remediation: "chmod u-s /usr/bin/find", ComplianceTag: "CIS-6.1.13"},
		},
		{
			name: "SGIDResult", modelsVal: SGIDResult{}, scannerVal: scanners.SGIDResult{},
			sampleVal: SGIDResult{Path: "/usr/bin/wall", OwnerGroup: "shadow", IsDangerous: true, Reason: "SGID shadow", ExploitHint: "wall", Remediation: "chmod g-s /usr/bin/wall", ComplianceTag: "CIS-6.1.14"},
		},
		{
			name: "CapabilityResult", modelsVal: CapabilityResult{}, scannerVal: scanners.CapabilityResult{},
			sampleVal: CapabilityResult{Path: "/usr/bin/python3", Capabilities: "cap_setuid+ep", IsDangerous: true, ExploitHint: "python3 -c 'import os; os.setuid(0)'", Remediation: "setcap -r /usr/bin/python3", ComplianceTag: "CIS-6.1.15"},
		},
		{
			name: "WriteableResult", modelsVal: WriteableResult{}, scannerVal: scanners.WriteableResult{},
			sampleVal: WriteableResult{Path: "/usr/local/bin/backup.sh", Owner: "root", OwnerUID: 0, CurrentUserOwns: false, IsExecutable: true, IsDangerous: true, Type: "script", RiskLevel: "CRITICAL", Reason: "Writable root script", Remediation: "chmod 0755", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "FilePermissionResult", modelsVal: FilePermissionResult{}, scannerVal: scanners.FilePermissionResult{},
			sampleVal: FilePermissionResult{Path: "/etc/shadow", Permissions: "-rw-rw-rw-", Owner: "root", OwnerUID: 0, IsWorldWritable: true, IsGroupWritable: true, IsWorldReadable: true, CanWrite: true, IsDangerous: true, Issue: "World-writable shadow", Remediation: "chmod 0640 /etc/shadow", ComplianceTag: "CIS-6.1.3"},
		},
		{
			name: "FilePermExploitResult", modelsVal: FilePermExploitResult{}, scannerVal: scanners.FilePermExploitResult{},
			sampleVal: FilePermExploitResult{Path: "/usr/local/bin/suid", Owner: "root", OwnerUID: 0, Group: "root", GroupGID: 0, Permissions: "-rwsr-xr-x", HasSUID: true, HasSGID: false, HasStickyBit: false, IsDangerous: true, ExploitMethod: "PATH Hijack", PotentialAttackVector: "service", RelativePathCommands: []string{"service"}, CurrentUserUID: 1000, UnusedBits: "0", Remediation: "Use absolute paths", ComplianceTag: "CIS-6.1.13"},
		},
		{
			name: "ELFRPathResult", modelsVal: ELFRPathResult{}, scannerVal: scanners.ELFRPathResult{},
			sampleVal: ELFRPathResult{Path: "/usr/local/bin/custom", TagType: "RPATH", Value: "/tmp/lib", RiskLevel: "CRITICAL", Reason: "Writable RPATH", ExploitHint: "gcc -shared", Remediation: "chrpath -d", ComplianceTag: "CIS-1.5.3", IsDangerous: true},
		},
		{
			name: "FstabResult", modelsVal: FstabResult{}, scannerVal: scanners.FstabResult{},
			sampleVal: FstabResult{Device: "/dev/sdb1", MountPoint: "/mnt/shared", FSType: "ext4", Options: "users,exec,suid", RiskLevel: "HIGH", Reason: "User-mountable SUID", ExploitHint: "mount /mnt/shared", Remediation: "Add nosuid,noexec", ComplianceTag: "CIS-1.1.15", IsDangerous: true},
		},
		{
			name: "MountResult", modelsVal: MountResult{}, scannerVal: scanners.MountResult{},
			sampleVal: MountResult{MountPoint: "/dev/shm", FSType: "tmpfs", Options: "rw,relatime", MissingFlag: "noexec,nosuid", RiskLevel: "HIGH", Reason: "Missing noexec/nosuid", ExploitHint: "cp /bin/sh /dev/shm/sh", Remediation: "mount -o remount,noexec,nosuid /dev/shm", ComplianceTag: "CIS-1.1.8", IsDangerous: true},
		},
		{
			name: "TmpfilesResult", modelsVal: TmpfilesResult{}, scannerVal: scanners.TmpfilesResult{},
			sampleVal: TmpfilesResult{Path: "/etc/tmpfiles.d/app.conf", Type: "WritableConfig", LineNumber: 3, Directive: "Z", Target: "/var/run/app", RiskLevel: "CRITICAL", Reason: "Writable tmpfiles drop-in", ExploitHint: "echo >> app.conf", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "PATHHijackResult", modelsVal: PATHHijackResult{}, scannerVal: scanners.PATHHijackResult{},
			sampleVal: PATHHijackResult{Directory: "/usr/local/games", IsWriteable: true, IsEmpty: false, IsDot: false, IsDangerous: true, Reason: "Writable PATH dir", Remediation: "chmod 0755", ComplianceTag: "CIS-6.2.6"},
		},
		{
			name: "WildcardResult", modelsVal: WildcardResult{}, scannerVal: scanners.WildcardResult{},
			sampleVal: WildcardResult{SourceFile: "/etc/crontab", ScriptPath: "/usr/local/bin/archive.sh", Command: "tar czf /tmp/b.tgz *", VulnerableCmd: "tar", WorkingDir: "/var/backups", RiskLevel: "CRITICAL", IsWritableDir: true, Reason: "Unquoted tar wildcard", ExploitHint: "touch --checkpoint=1", Remediation: "Use ./*", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "PythonHijackResult", modelsVal: PythonHijackResult{}, scannerVal: scanners.PythonHijackResult{},
			sampleVal: PythonHijackResult{Type: "WritableSysPath", Path: "/usr/lib/python3/dist-packages", ScriptName: "/opt/cron.py", RiskLevel: "CRITICAL", Reason: "Writable dist-packages", ExploitHint: "echo > os.py", Remediation: "chmod 0755", ComplianceTag: "CIS-6.2.6", IsDangerous: true},
		},
		{
			name: "VenvWrapResult", modelsVal: VenvWrapResult{}, scannerVal: scanners.VenvWrapResult{},
			sampleVal: VenvWrapResult{Path: "/opt/venv/bin/activate", TargetType: "VirtualEnv", RiskLevel: "HIGH", Reason: "Writable venv activate", ExploitHint: "echo >> activate", Remediation: "chown -R root:root", ComplianceTag: "CIS-6.1.10", IsDangerous: true},
		},
		{
			name: "GitHookResult", modelsVal: GitHookResult{}, scannerVal: scanners.GitHookResult{},
			sampleVal: GitHookResult{RepoPath: "/opt/deploy/.git", HookPath: "/opt/deploy/.git/hooks/post-merge", HookName: "post-merge", OwnerUID: 0, RiskLevel: "CRITICAL", Reason: "Writable git hook", ExploitHint: "echo > post-merge", Remediation: "chmod 0755", ComplianceTag: "CIS-6.1.10", IsDangerous: true},
		},
	}
}

func assertStructLayoutParity(t *testing.T, name string, mt, st reflect.Type) {
	t.Helper()
	if mt.Name() != st.Name() {
		t.Fatalf("T1.1.3 (%s): type name mismatch: models=%q vs scanners=%q", name, mt.Name(), st.Name())
	}
	if mt.NumField() != st.NumField() {
		t.Fatalf("T1.1.3 (%s): field count mismatch: models=%d vs scanners=%d", name, mt.NumField(), st.NumField())
	}
	for i := 0; i < mt.NumField(); i++ {
		mf := mt.Field(i)
		sf := st.Field(i)
		if mf.Name != sf.Name {
			t.Errorf("T1.1.3 (%s): field[%d] name mismatch: models=%q vs scanners=%q", name, i, mf.Name, sf.Name)
		}
		if mf.Tag != sf.Tag {
			t.Errorf("T1.1.3 (%s.%s): struct tag mismatch: models=%q vs scanners=%q", name, mf.Name, mf.Tag, sf.Tag)
		}
		if mf.Type.String() != sf.Type.String() && mf.Type.Kind() != sf.Type.Kind() {
			t.Errorf("T1.1.3 (%s.%s): type mismatch: models=%v vs scanners=%v", name, mf.Name, mf.Type, sf.Type)
		}
	}
}

func assertJSONRoundTrip(t *testing.T, name string, sample any) {
	t.Helper()
	b1, err := json.Marshal(sample)
	if err != nil {
		t.Fatalf("T1.1.4 (%s): first json.Marshal failed: %v", name, err)
	}
	ptr := reflect.New(reflect.TypeOf(sample)).Interface()
	if err := json.Unmarshal(b1, ptr); err != nil {
		t.Fatalf("T1.1.4 (%s): json.Unmarshal failed: %v", name, err)
	}
	got := reflect.ValueOf(ptr).Elem().Interface()
	if !reflect.DeepEqual(got, sample) {
		t.Fatalf("T1.1.4 (%s): unmarshaled value %+v != original %+v", name, got, sample)
	}
	b2, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("T1.1.4 (%s): second json.Marshal failed: %v", name, err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("T1.1.4 (%s): JSON round-trip bytes drifted:\n1: %s\n2: %s", name, b1, b2)
	}
}

// TestT1_1_3_T1_1_4_FindingsStructParityAndJSONRoundTrip verifies field names, field order,
// json tags (T1.1.3), and JSON marshal->unmarshal->marshal stability (T1.1.4) for migrated finding structs.
func TestT1_1_3_T1_1_4_FindingsStructParityAndJSONRoundTrip(t *testing.T) {
	fsPairs := filesystemParityPairs()
	if len(fsPairs) != 15 {
		t.Fatalf("T1.1.3: expected 15 filesystem finding types in M04.1, got %d", len(fsPairs))
	}
	sysPairs := systemParityPairs()
	if len(sysPairs) != 21 {
		t.Fatalf("T1.1.3: expected 21 system finding types in M04.2, got %d", len(sysPairs))
	}
	netPairs := networkParityPairs()
	if len(netPairs) != 4 {
		t.Fatalf("T1.1.3: expected 4 network finding types in M04.3, got %d", len(netPairs))
	}
	credPairs := credentialsParityPairs()
	if len(credPairs) != 13 {
		t.Fatalf("T1.1.3: expected 13 credentials finding types in M04.4, got %d", len(credPairs))
	}
	allPairs := append(append(append(fsPairs, sysPairs...), netPairs...), credPairs...)
	for _, p := range allPairs {
		assertStructLayoutParity(t, p.name, reflect.TypeOf(p.modelsVal), reflect.TypeOf(p.scannerVal))
		assertJSONRoundTrip(t, p.name, p.sampleVal)
	}

	// T1.1.4 explicit nil and non-nil PtraceScope pointer round-trip verification.
	type ptraceEnvelope struct {
		PtraceScope *PtraceScopeResult `json:"ptrace_scope,omitempty"`
	}
	assertJSONRoundTrip(t, "PtraceScope(nil)", ptraceEnvelope{PtraceScope: nil})
	assertJSONRoundTrip(t, "PtraceScope(non-nil)", ptraceEnvelope{
		PtraceScope: &PtraceScopeResult{Scope: 0, IsDangerous: true, Reason: "ptrace_scope is 0"},
	})
}

func systemParityPairs() []structParityPair {
	return append(systemParityPairsPart1(), systemParityPairsPart2()...)
}

func systemParityPairsPart1() []structParityPair {
	return []structParityPair{
		{
			name: "CronJobResult", modelsVal: CronJobResult{}, scannerVal: scanners.CronJobResult{},
			sampleVal: CronJobResult{Owner: "root", Schedule: "* * * * *", Command: "/usr/local/bin/backup.sh", IsRootJob: true, IsPrivilegedJob: true, IsDangerous: true, RiskLevel: "CRITICAL", Reason: "Writable cron script", CronFile: "/etc/crontab", Remediation: "chmod 0700", ComplianceTag: "CIS-5.1.2"},
		},
		{
			name: "CronDirResult", modelsVal: CronDirResult{}, scannerVal: scanners.CronDirResult{},
			sampleVal: CronDirResult{Path: "/etc/cron.d", RiskLevel: "CRITICAL", Reason: "Writable cron dir", ExploitHint: "echo > /etc/cron.d/pwn", Remediation: "chmod 0755", ComplianceTag: "CIS-5.1.3", IsDangerous: true},
		},
		{
			name: "SystemdTimerResult", modelsVal: SystemdTimerResult{}, scannerVal: scanners.SystemdTimerResult{},
			sampleVal: SystemdTimerResult{Path: "/etc/systemd/system/cleanup.timer", ServiceName: "cleanup.service", IsDangerous: true, Reason: "Writable timer", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8"},
		},
		{
			name: "SystemdOverrideResult", modelsVal: SystemdOverrideResult{}, scannerVal: scanners.SystemdOverrideResult{},
			sampleVal: SystemdOverrideResult{Path: "/etc/systemd/system/ssh.service.d/override.conf", ServiceName: "ssh.service", Type: "WritableDropIn", RiskLevel: "CRITICAL", Reason: "Writable drop-in", ExploitHint: "ExecStartPre=", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "ServiceAuditResult", modelsVal: ServiceAuditResult{}, scannerVal: scanners.ServiceAuditResult{},
			sampleVal: ServiceAuditResult{ServiceName: "redis-server", Port: 6379, IsDangerous: true, Reason: "Unauthenticated Redis", ExploitHint: "redis-cli", Remediation: "requirepass", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "PackageAuditResult", modelsVal: PackageAuditResult{}, scannerVal: scanners.PackageAuditResult{},
			sampleVal: PackageAuditResult{Name: "apt-hook", Path: "/etc/apt/apt.conf.d", RiskLevel: "CRITICAL", IsDangerous: true, Reason: "Writable APT hook dir", ExploitHint: "Pre-Invoke", IsHookDir: true, Remediation: "chmod 0755", ComplianceTag: "CIS-1.2.1"},
		},
		{
			name: "AtJobResult", modelsVal: AtJobResult{}, scannerVal: scanners.AtJobResult{},
			sampleVal: AtJobResult{Path: "/var/spool/cron/atjobs/a0000101", RiskLevel: "CRITICAL", Reason: "Writable at job", ExploitHint: "echo >> a0000101", Remediation: "chmod 0700", ComplianceTag: "CIS-5.1.7", IsDangerous: true},
		},
		{
			name: "LogrotateResult", modelsVal: LogrotateResult{}, scannerVal: scanners.LogrotateResult{},
			sampleVal: LogrotateResult{ConfigPath: "/etc/logrotate.d/app", IsWritable: true, PostrotatePaths: []string{"/usr/local/bin/rotate.sh"}, RiskLevel: "CRITICAL", Reason: "Writable logrotate", Remediation: "chmod 0644", ComplianceTag: "CIS-4.3"},
		},
		{
			name: "EnvFileResult", modelsVal: EnvFileResult{}, scannerVal: scanners.EnvFileResult{},
			sampleVal: EnvFileResult{ServiceFile: "/etc/systemd/system/app.service", ServiceName: "app.service", EnvFilePath: "/etc/default/app", IsWritable: true, InjectionType: "LD_PRELOAD", RiskLevel: "CRITICAL", Reason: "Writable env file", Remediation: "chmod 0640", ComplianceTag: "CIS-5.1.8"},
		},
		{
			name: "XinetdResult", modelsVal: XinetdResult{}, scannerVal: scanners.XinetdResult{},
			sampleVal: XinetdResult{ConfigFile: "/etc/xinetd.d/backdoor", ServiceName: "backdoor", ServerBinary: "/usr/local/bin/srv", RiskLevel: "CRITICAL", Reason: "Writable xinetd binary", ExploitHint: "cp /bin/sh", Remediation: "chmod 0755", ComplianceTag: "CIS-2.1.1", IsDangerous: true},
		},
	}
}

func systemParityPairsPart2() []structParityPair {
	return []structParityPair{
		{
			name: "UdevResult", modelsVal: UdevResult{}, scannerVal: scanners.UdevResult{},
			sampleVal: UdevResult{Path: "/usr/local/bin/usb-hook.sh", RuleFile: "/etc/udev/rules.d/99-usb.rules", Directive: "RUN+=", RiskLevel: "CRITICAL", Reason: "Writable udev target", ExploitHint: "udevadm trigger", Remediation: "chmod 0755", ComplianceTag: "CIS-1.1.22", IsDangerous: true},
		},
		{
			name: "AuditdResult", modelsVal: AuditdResult{}, scannerVal: scanners.AuditdResult{},
			sampleVal: AuditdResult{DaemonName: "auditd", Status: "inactive", RuleCount: 0, RiskLevel: "MEDIUM", Reason: "Auditd inactive", ExploitHint: "Unmonitored", Remediation: "systemctl enable auditd", ComplianceTag: "CIS-4.1.1", IsDangerous: true},
		},
		{
			name: "PolkitRuleResult", modelsVal: PolkitRuleResult{}, scannerVal: scanners.PolkitRuleResult{},
			sampleVal: PolkitRuleResult{FilePath: "/etc/polkit-1/rules.d/10-admin.rules", Action: "*", Authorized: "polkit.Result.YES", IsDangerous: true, Reason: "Unconditional YES", Remediation: "Restrict group", ComplianceTag: "CIS-5.3.1"},
		},
		{
			name: "ProcessResult", modelsVal: ProcessResult{}, scannerVal: scanners.ProcessResult{},
			sampleVal: ProcessResult{PID: 1042, User: "root", UID: 0, Command: "/usr/local/bin/backup.sh", IsDangerous: true, Reason: "Writable binary", EnvSecrets: []string{"SECRET=1"}},
		},
		{
			name: "PtraceScopeResult", modelsVal: PtraceScopeResult{}, scannerVal: scanners.PtraceScopeResult{},
			sampleVal: PtraceScopeResult{Scope: 0, IsDangerous: true, Reason: "ptrace_scope is 0"},
		},
		{
			name: "KernelVulnerability", modelsVal: KernelVulnerability{}, scannerVal: scanners.KernelVulnerability{},
			sampleVal: KernelVulnerability{CVE: "CVE-2022-0847", Name: "DirtyPipe", Description: "Pipe overwrite", MinVersion: [3]int{5, 8, 0}, MaxVersion: [3]int{5, 16, 10}, FixedIn: map[string]string{"ubuntu": "5.15.0-25"}, IsCritical: true, ExploitHint: "dirtypipe", PatchStatus: "unpatched", Confidence: "high", Severity: "CRITICAL", ContainerNote: "host kernel", Remediation: "Upgrade kernel", ComplianceTag: "CIS-1.8"},
		},
		{
			name: "VersionInfo", modelsVal: VersionInfo{}, scannerVal: scanners.VersionInfo{},
			sampleVal: VersionInfo{Software: "Kernel", Version: "5.15.0", FullOutput: "Linux 5.15.0", IsDangerous: true, Vulnerabilities: []KernelVulnerability{{CVE: "CVE-2022-0847", Name: "DirtyPipe", MinVersion: [3]int{5, 8, 0}, MaxVersion: [3]int{5, 16, 10}, IsCritical: true}}, Remediation: "Upgrade kernel", ComplianceTag: "CIS-1.8"},
		},
		{
			name: "KernelConfigResult", modelsVal: KernelConfigResult{}, scannerVal: scanners.KernelConfigResult{},
			sampleVal: KernelConfigResult{ConfigKey: "CONFIG_STRICT_DEVMEM", Value: "n", RiskLevel: "HIGH", IsDangerous: true, Reason: "/dev/mem enabled", Remediation: "Enable CONFIG_STRICT_DEVMEM=y", ComplianceTag: "CIS-1.5.1"},
		},
		{
			name: "SysctlResult", modelsVal: SysctlResult{}, scannerVal: scanners.SysctlResult{},
			sampleVal: SysctlResult{Key: "kernel.unprivileged_userns_clone", CurrentValue: "1", ExpectedVal: "0", RiskLevel: "HIGH", Reason: "Userns enabled", ExploitHint: "unshare -U -r", Remediation: "sysctl -w", ComplianceTag: "CIS-1.5.4", IsDangerous: true},
		},
		{
			name: "LDNSSResult", modelsVal: LDNSSResult{}, scannerVal: scanners.LDNSSResult{},
			sampleVal: LDNSSResult{Path: "/etc/ld.so.conf.d/custom.conf", RiskLevel: "CRITICAL", Reason: "Writable linker path", ExploitHint: "ldconfig", Remediation: "chmod 0755", ComplianceTag: "CIS-1.5.3", IsDangerous: true},
		},
		{
			name: "ModprobeResult", modelsVal: ModprobeResult{}, scannerVal: scanners.ModprobeResult{},
			sampleVal: ModprobeResult{Path: "/etc/modprobe.d/custom.conf", Directive: "install dummy /tmp/pwn.sh", RiskLevel: "CRITICAL", Reason: "Writable modprobe hook", ExploitHint: "modprobe dummy", Remediation: "chmod 0644", ComplianceTag: "CIS-1.1.1", IsDangerous: true},
		},
	}
}

func networkParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "NetworkConnectionResult", modelsVal: NetworkConnectionResult{}, scannerVal: scanners.NetworkConnectionResult{},
			sampleVal: NetworkConnectionResult{Protocol: "tcp", LocalAddr: "127.0.0.1", LocalPort: 6379, RemoteAddr: "0.0.0.0", RemotePort: 0, State: "LISTEN", PID: 1042, ProcessName: "redis-server", IsDangerous: true, RiskLevel: "HIGH", Reason: "Internal loopback listener", Remediation: "Bind with auth", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "NFSExportResult", modelsVal: NFSExportResult{}, scannerVal: scanners.NFSExportResult{},
			sampleVal: NFSExportResult{Path: "/srv/nfs", ExportedTo: "*", Options: "rw,sync,no_root_squash", HasNoRootSquash: true, HasNoAllSquash: false, IsWritable: true, IsDangerous: true, RiskSummary: "CRITICAL", Remediation: "Use root_squash", ComplianceTag: "CIS-2.2.7"},
		},
		{
			name: "SocketResult", modelsVal: SocketResult{}, scannerVal: scanners.SocketResult{},
			sampleVal: SocketResult{Path: "/var/run/custom.sock", Owner: "root", OwnerUID: 0, Permissions: "srwxrwxrwx", IsWritable: true, IsDangerous: true, Service: "customd", Remediation: "chmod 0660", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "CloudMetaResult", modelsVal: CloudMetaResult{}, scannerVal: scanners.CloudMetaResult{},
			sampleVal: CloudMetaResult{Provider: "Kubernetes", Path: "/var/run/secrets/kubernetes.io/serviceaccount/token", RiskLevel: "CRITICAL", Reason: "Readable K8s SA token", TokenSnippet: "eyJhbGci...", ExploitHint: "kubectl --token", Remediation: "automountServiceAccountToken: false", ComplianceTag: "CIS-K8S-5.1.6", IsDangerous: true},
		},
	}
}

func credentialsParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "SensitiveFileResult", modelsVal: SensitiveFileResult{}, scannerVal: scanners.SensitiveFileResult{},
			sampleVal: SensitiveFileResult{Path: "/home/tester/.aws/credentials", Type: "AWS Credentials", RiskLevel: "CRITICAL", Remediation: "chmod 0600", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "SensitiveContentResult", modelsVal: SensitiveContentResult{}, scannerVal: scanners.SensitiveContentResult{},
			sampleVal: SensitiveContentResult{Path: "/var/www/html/.env", Snippet: "DB_PASSWORD=secret", Remediation: "Use secret manager", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "SudoPrivilegeResult", modelsVal: SudoPrivilegeResult{}, scannerVal: scanners.SudoPrivilegeResult{},
			sampleVal: SudoPrivilegeResult{Command: "(ALL) NOPASSWD: /usr/bin/vim", RunAs: "root", NoPassword: true, IsDangerous: true, HasSetEnv: true, HasLDPreload: true, RiskLevel: "CRITICAL", Reason: "NOPASSWD GTFOBins", Remediation: "Remove NOPASSWD", ComplianceTag: "CIS-5.3.3"},
		},
		{
			name: "SudoTokenResult", modelsVal: SudoTokenResult{}, scannerVal: scanners.SudoTokenResult{},
			sampleVal: SudoTokenResult{Vector: "PtraceTTY", Path: "/run/sudo/ts/tester", RiskLevel: "CRITICAL", IsDangerous: true, Reason: "Active sudo ticket", ExploitHint: "sudo_inject", Remediation: "Set timestamp_timeout=0", ComplianceTag: "CIS-5.3.6"},
		},
		{
			name: "SudoersDropinResult", modelsVal: SudoersDropinResult{}, scannerVal: scanners.SudoersDropinResult{},
			sampleVal: SudoersDropinResult{Path: "/etc/sudoers.d/90-cloud-init-users", RiskLevel: "CRITICAL", Reason: "Writable sudoers drop-in", ExploitHint: "echo >> 90-cloud-init-users", Remediation: "chmod 0440", ComplianceTag: "CIS-5.3.2", IsDangerous: true},
		},
		{
			name: "SSHKeyResult", modelsVal: SSHKeyResult{}, scannerVal: scanners.SSHKeyResult{},
			sampleVal: SSHKeyResult{Path: "/root/.ssh/authorized_keys", Type: "WritableAuthorizedKeys", TargetUser: "root", IsDangerous: true, Reason: "Writable authorized_keys", Preview: "ssh-ed25519 AAAA...", Remediation: "chmod 0600", ComplianceTag: "CIS-5.2.1"},
		},
		{
			name: "HistorySecretResult", modelsVal: HistorySecretResult{}, scannerVal: scanners.HistorySecretResult{},
			sampleVal: HistorySecretResult{User: "tester", HistoryFile: "/home/tester/.bash_history", LineNumber: 12, Command: "mysql -u root -pSecret", RiskLevel: "HIGH", Reason: "Inline password", Remediation: "Clear history", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "PAMResult", modelsVal: PAMResult{}, scannerVal: scanners.PAMResult{},
			sampleVal: PAMResult{Path: "/etc/pam.d/common-auth", Type: "pam_exec", RiskLevel: "CRITICAL", Reason: "Writable pam_exec script", ExploitHint: "su -", Remediation: "chmod 0755", ComplianceTag: "CIS-5.4.1", IsDangerous: true},
		},
		{
			name: "GroupResult", modelsVal: GroupResult{}, scannerVal: scanners.GroupResult{},
			sampleVal: GroupResult{GroupName: "docker", IsDangerous: true, Reason: "Docker group membership", ExploitHint: "docker run -v /:/mnt", Remediation: "gpasswd -d tester docker", ComplianceTag: "CIS-Docker-1.1"},
		},
		{
			name: "SessionHijackResult", modelsVal: SessionHijackResult{}, scannerVal: scanners.SessionHijackResult{},
			sampleVal: SessionHijackResult{Path: "/tmp/tmux-0/default", TargetUser: "root", IsDangerous: true, Reason: "Writable tmux socket", Remediation: "chmod 0700", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "XAuthorityResult", modelsVal: XAuthorityResult{}, scannerVal: scanners.XAuthorityResult{},
			sampleVal: XAuthorityResult{Path: "/root/.Xauthority", TargetUser: "root", IsDangerous: true, Reason: "Readable XAuthority", Remediation: "chmod 0600", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "ProcEnvResult", modelsVal: ProcEnvResult{}, scannerVal: scanners.ProcEnvResult{},
			sampleVal: ProcEnvResult{PID: 1042, ProcessName: "backup.sh", Key: "AWS_SECRET_ACCESS_KEY", ValueSample: "AKIA...99", RiskLevel: "CRITICAL", Reason: "Secret in /proc/environ", ExploitHint: "strings /proc/1042/environ", Remediation: "Use secret file", ComplianceTag: "CIS-6.2.10", IsDangerous: true},
		},
		{
			name: "ShellRCResult", modelsVal: ShellRCResult{}, scannerVal: scanners.ShellRCResult{},
			sampleVal: ShellRCResult{Path: "/root/.bashrc", RiskLevel: "CRITICAL", Reason: "Root .bashrc sources writable file", ExploitHint: "echo >> /opt/env.sh", Remediation: "chmod 0644", ComplianceTag: "CIS-6.2.8", IsDangerous: true},
		},
	}
}
