package models_test

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/models"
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
			name: "SUIDResult", modelsVal: models.SUIDResult{}, scannerVal: scanners.SUIDResult{},
			sampleVal: models.SUIDResult{Path: "/usr/bin/find", IsDangerous: true, Reason: "GTFOBins", WritableLibraryPaths: []string{"/opt/lib"}, ExploitHint: "find . -exec /bin/sh -p \\;", Remediation: "chmod u-s /usr/bin/find", ComplianceTag: "CIS-6.1.13"},
		},
		{
			name: "SGIDResult", modelsVal: models.SGIDResult{}, scannerVal: scanners.SGIDResult{},
			sampleVal: models.SGIDResult{Path: "/usr/bin/wall", OwnerGroup: "shadow", IsDangerous: true, Reason: "SGID shadow", ExploitHint: "wall", Remediation: "chmod g-s /usr/bin/wall", ComplianceTag: "CIS-6.1.14"},
		},
		{
			name: "CapabilityResult", modelsVal: models.CapabilityResult{}, scannerVal: scanners.CapabilityResult{},
			sampleVal: models.CapabilityResult{Path: "/usr/bin/python3", Capabilities: "cap_setuid+ep", IsDangerous: true, ExploitHint: "python3 -c 'import os; os.setuid(0)'", Remediation: "setcap -r /usr/bin/python3", ComplianceTag: "CIS-6.1.15"},
		},
		{
			name: "WriteableResult", modelsVal: models.WriteableResult{}, scannerVal: scanners.WriteableResult{},
			sampleVal: models.WriteableResult{Path: "/usr/local/bin/backup.sh", Owner: "root", OwnerUID: 0, CurrentUserOwns: false, IsExecutable: true, IsDangerous: true, Type: "script", RiskLevel: "CRITICAL", Reason: "Writable root script", Remediation: "chmod 0755", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "FilePermissionResult", modelsVal: models.FilePermissionResult{}, scannerVal: scanners.FilePermissionResult{},
			sampleVal: models.FilePermissionResult{Path: "/etc/shadow", Permissions: "-rw-rw-rw-", Owner: "root", OwnerUID: 0, IsWorldWritable: true, IsGroupWritable: true, IsWorldReadable: true, CanWrite: true, IsDangerous: true, Issue: "World-writable shadow", Remediation: "chmod 0640 /etc/shadow", ComplianceTag: "CIS-6.1.3"},
		},
		{
			name: "FilePermExploitResult", modelsVal: models.FilePermExploitResult{}, scannerVal: scanners.FilePermExploitResult{},
			sampleVal: models.FilePermExploitResult{Path: "/usr/local/bin/suid", Owner: "root", OwnerUID: 0, Group: "root", GroupGID: 0, Permissions: "-rwsr-xr-x", HasSUID: true, HasSGID: false, HasStickyBit: false, IsDangerous: true, ExploitMethod: "PATH Hijack", PotentialAttackVector: "service", RelativePathCommands: []string{"service"}, CurrentUserUID: 1000, UnusedBits: "0", Remediation: "Use absolute paths", ComplianceTag: "CIS-6.1.13"},
		},
		{
			name: "ELFRPathResult", modelsVal: models.ELFRPathResult{}, scannerVal: scanners.ELFRPathResult{},
			sampleVal: models.ELFRPathResult{Path: "/usr/local/bin/custom", TagType: "RPATH", Value: "/tmp/lib", RiskLevel: "CRITICAL", Reason: "Writable RPATH", ExploitHint: "gcc -shared", Remediation: "chrpath -d", ComplianceTag: "CIS-1.5.3", IsDangerous: true},
		},
		{
			name: "FstabResult", modelsVal: models.FstabResult{}, scannerVal: scanners.FstabResult{},
			sampleVal: models.FstabResult{Device: "/dev/sdb1", MountPoint: "/mnt/shared", FSType: "ext4", Options: "users,exec,suid", RiskLevel: "HIGH", Reason: "User-mountable SUID", ExploitHint: "mount /mnt/shared", Remediation: "Add nosuid,noexec", ComplianceTag: "CIS-1.1.15", IsDangerous: true},
		},
		{
			name: "MountResult", modelsVal: models.MountResult{}, scannerVal: scanners.MountResult{},
			sampleVal: models.MountResult{MountPoint: "/dev/shm", FSType: "tmpfs", Options: "rw,relatime", MissingFlag: "noexec,nosuid", RiskLevel: "HIGH", Reason: "Missing noexec/nosuid", ExploitHint: "cp /bin/sh /dev/shm/sh", Remediation: "mount -o remount,noexec,nosuid /dev/shm", ComplianceTag: "CIS-1.1.8", IsDangerous: true},
		},
		{
			name: "TmpfilesResult", modelsVal: models.TmpfilesResult{}, scannerVal: scanners.TmpfilesResult{},
			sampleVal: models.TmpfilesResult{Path: "/etc/tmpfiles.d/app.conf", Type: "WritableConfig", LineNumber: 3, Directive: "Z", Target: "/var/run/app", RiskLevel: "CRITICAL", Reason: "Writable tmpfiles drop-in", ExploitHint: "echo >> app.conf", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "PATHHijackResult", modelsVal: models.PATHHijackResult{}, scannerVal: scanners.PATHHijackResult{},
			sampleVal: models.PATHHijackResult{Directory: "/usr/local/games", IsWriteable: true, IsEmpty: false, IsDot: false, IsDangerous: true, Reason: "Writable PATH dir", Remediation: "chmod 0755", ComplianceTag: "CIS-6.2.6"},
		},
		{
			name: "WildcardResult", modelsVal: models.WildcardResult{}, scannerVal: scanners.WildcardResult{},
			sampleVal: models.WildcardResult{SourceFile: "/etc/crontab", ScriptPath: "/usr/local/bin/archive.sh", Command: "tar czf /tmp/b.tgz *", VulnerableCmd: "tar", WorkingDir: "/var/backups", RiskLevel: "CRITICAL", IsWritableDir: true, Reason: "Unquoted tar wildcard", ExploitHint: "touch --checkpoint=1", Remediation: "Use ./*", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "PythonHijackResult", modelsVal: models.PythonHijackResult{}, scannerVal: scanners.PythonHijackResult{},
			sampleVal: models.PythonHijackResult{Type: "WritableSysPath", Path: "/usr/lib/python3/dist-packages", ScriptName: "/opt/cron.py", RiskLevel: "CRITICAL", Reason: "Writable dist-packages", ExploitHint: "echo > os.py", Remediation: "chmod 0755", ComplianceTag: "CIS-6.2.6", IsDangerous: true},
		},
		{
			name: "VenvWrapResult", modelsVal: models.VenvWrapResult{}, scannerVal: scanners.VenvWrapResult{},
			sampleVal: models.VenvWrapResult{Path: "/opt/venv/bin/activate", TargetType: "VirtualEnv", RiskLevel: "HIGH", Reason: "Writable venv activate", ExploitHint: "echo >> activate", Remediation: "chown -R root:root", ComplianceTag: "CIS-6.1.10", IsDangerous: true},
		},
		{
			name: "GitHookResult", modelsVal: models.GitHookResult{}, scannerVal: scanners.GitHookResult{},
			sampleVal: models.GitHookResult{RepoPath: "/opt/deploy/.git", HookPath: "/opt/deploy/.git/hooks/post-merge", HookName: "post-merge", OwnerUID: 0, RiskLevel: "CRITICAL", Reason: "Writable git hook", ExploitHint: "echo > post-merge", Remediation: "chmod 0755", ComplianceTag: "CIS-6.1.10", IsDangerous: true},
		},
	}
}

func assertStructLayoutParity(t *testing.T, name string, mt, st reflect.Type) {
	t.Helper()
	if mt != st {
		t.Fatalf("T1.1.3/T1.1.5 (%s): expected identical reflect.Type after D2 alias, got models=%v vs scanners=%v", name, mt, st)
	}
	if mt.Name() != name || mt.NumField() == 0 {
		t.Fatalf("T1.1.3 (%s): unexpected type metadata: name=%q fields=%d", name, mt.Name(), mt.NumField())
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
// json tags (T1.1.3), and JSON marshal->unmarshal->marshal stability (T1.1.4) for all 58 finding structs.
func TestT1_1_3_T1_1_4_FindingsStructParityAndJSONRoundTrip(t *testing.T) {
	fsPairs := filesystemParityPairs()
	sysPairs := systemParityPairs()
	netPairs := networkParityPairs()
	credPairs := credentialsParityPairs()
	contPairs := containersParityPairs()

	if len(fsPairs) != 15 || len(sysPairs) != 21 || len(netPairs) != 4 || len(credPairs) != 13 || len(contPairs) != 5 {
		t.Fatalf("T1.1.3: unexpected domain counts: fs=%d sys=%d net=%d creds=%d containers=%d",
			len(fsPairs), len(sysPairs), len(netPairs), len(credPairs), len(contPairs))
	}

	allPairs := append(append(append(append(fsPairs, sysPairs...), netPairs...), credPairs...), contPairs...)
	if len(allPairs) != 58 {
		t.Fatalf("T1.1.3: expected 58 total finding structs (57 sections + KernelVulnerability), got %d", len(allPairs))
	}

	for _, p := range allPairs {
		assertStructLayoutParity(t, p.name, reflect.TypeOf(p.modelsVal), reflect.TypeOf(p.scannerVal))
		assertJSONRoundTrip(t, p.name, p.sampleVal)
	}

	// T1.1.4 explicit nil and non-nil PtraceScope pointer round-trip verification.
	type ptraceEnvelope struct {
		PtraceScope *models.PtraceScopeResult `json:"ptrace_scope,omitempty"`
	}
	assertJSONRoundTrip(t, "PtraceScope(nil)", ptraceEnvelope{PtraceScope: nil})
	assertJSONRoundTrip(t, "PtraceScope(non-nil)", ptraceEnvelope{
		PtraceScope: &models.PtraceScopeResult{Scope: 0, IsDangerous: true, Reason: "ptrace_scope is 0"},
	})
}

func systemParityPairs() []structParityPair {
	return append(systemParityPairsPart1(), systemParityPairsPart2()...)
}

func systemParityPairsPart1() []structParityPair {
	return []structParityPair{
		{
			name: "CronJobResult", modelsVal: models.CronJobResult{}, scannerVal: scanners.CronJobResult{},
			sampleVal: models.CronJobResult{Owner: "root", Schedule: "* * * * *", Command: "/usr/local/bin/backup.sh", IsRootJob: true, IsPrivilegedJob: true, IsDangerous: true, RiskLevel: "CRITICAL", Reason: "Writable cron script", CronFile: "/etc/crontab", Remediation: "chmod 0700", ComplianceTag: "CIS-5.1.2"},
		},
		{
			name: "CronDirResult", modelsVal: models.CronDirResult{}, scannerVal: scanners.CronDirResult{},
			sampleVal: models.CronDirResult{Path: "/etc/cron.d", RiskLevel: "CRITICAL", Reason: "Writable cron dir", ExploitHint: "echo > /etc/cron.d/pwn", Remediation: "chmod 0755", ComplianceTag: "CIS-5.1.3", IsDangerous: true},
		},
		{
			name: "SystemdTimerResult", modelsVal: models.SystemdTimerResult{}, scannerVal: scanners.SystemdTimerResult{},
			sampleVal: models.SystemdTimerResult{Path: "/etc/systemd/system/cleanup.timer", ServiceName: "cleanup.service", IsDangerous: true, Reason: "Writable timer", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8"},
		},
		{
			name: "SystemdOverrideResult", modelsVal: models.SystemdOverrideResult{}, scannerVal: scanners.SystemdOverrideResult{},
			sampleVal: models.SystemdOverrideResult{Path: "/etc/systemd/system/ssh.service.d/override.conf", ServiceName: "ssh.service", Type: "WritableDropIn", RiskLevel: "CRITICAL", Reason: "Writable drop-in", ExploitHint: "ExecStartPre=", Remediation: "chmod 0644", ComplianceTag: "CIS-5.1.8", IsDangerous: true},
		},
		{
			name: "ServiceAuditResult", modelsVal: models.ServiceAuditResult{}, scannerVal: scanners.ServiceAuditResult{},
			sampleVal: models.ServiceAuditResult{ServiceName: "redis-server", Port: 6379, IsDangerous: true, Reason: "Unauthenticated Redis", ExploitHint: "redis-cli", Remediation: "requirepass", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "PackageAuditResult", modelsVal: models.PackageAuditResult{}, scannerVal: scanners.PackageAuditResult{},
			sampleVal: models.PackageAuditResult{Name: "apt-hook", Path: "/etc/apt/apt.conf.d", RiskLevel: "CRITICAL", IsDangerous: true, Reason: "Writable APT hook dir", ExploitHint: "Pre-Invoke", IsHookDir: true, Remediation: "chmod 0755", ComplianceTag: "CIS-1.2.1"},
		},
		{
			name: "AtJobResult", modelsVal: models.AtJobResult{}, scannerVal: scanners.AtJobResult{},
			sampleVal: models.AtJobResult{Path: "/var/spool/cron/atjobs/a0000101", RiskLevel: "CRITICAL", Reason: "Writable at job", ExploitHint: "echo >> a0000101", Remediation: "chmod 0700", ComplianceTag: "CIS-5.1.7", IsDangerous: true},
		},
		{
			name: "LogrotateResult", modelsVal: models.LogrotateResult{}, scannerVal: scanners.LogrotateResult{},
			sampleVal: models.LogrotateResult{ConfigPath: "/etc/logrotate.d/app", IsWritable: true, PostrotatePaths: []string{"/usr/local/bin/rotate.sh"}, RiskLevel: "CRITICAL", Reason: "Writable logrotate", Remediation: "chmod 0644", ComplianceTag: "CIS-4.3"},
		},
		{
			name: "EnvFileResult", modelsVal: models.EnvFileResult{}, scannerVal: scanners.EnvFileResult{},
			sampleVal: models.EnvFileResult{ServiceFile: "/etc/systemd/system/app.service", ServiceName: "app.service", EnvFilePath: "/etc/default/app", IsWritable: true, InjectionType: "LD_PRELOAD", RiskLevel: "CRITICAL", Reason: "Writable env file", Remediation: "chmod 0640", ComplianceTag: "CIS-5.1.8"},
		},
		{
			name: "XinetdResult", modelsVal: models.XinetdResult{}, scannerVal: scanners.XinetdResult{},
			sampleVal: models.XinetdResult{ConfigFile: "/etc/xinetd.d/backdoor", ServiceName: "backdoor", ServerBinary: "/usr/local/bin/srv", RiskLevel: "CRITICAL", Reason: "Writable xinetd binary", ExploitHint: "cp /bin/sh", Remediation: "chmod 0755", ComplianceTag: "CIS-2.1.1", IsDangerous: true},
		},
	}
}

func systemParityPairsPart2() []structParityPair {
	return []structParityPair{
		{
			name: "UdevResult", modelsVal: models.UdevResult{}, scannerVal: scanners.UdevResult{},
			sampleVal: models.UdevResult{Path: "/usr/local/bin/usb-hook.sh", RuleFile: "/etc/udev/rules.d/99-usb.rules", Directive: "RUN+=", RiskLevel: "CRITICAL", Reason: "Writable udev target", ExploitHint: "udevadm trigger", Remediation: "chmod 0755", ComplianceTag: "CIS-1.1.22", IsDangerous: true},
		},
		{
			name: "AuditdResult", modelsVal: models.AuditdResult{}, scannerVal: scanners.AuditdResult{},
			sampleVal: models.AuditdResult{DaemonName: "auditd", Status: "inactive", RuleCount: 0, RiskLevel: "MEDIUM", Reason: "Auditd inactive", ExploitHint: "Unmonitored", Remediation: "systemctl enable auditd", ComplianceTag: "CIS-4.1.1", IsDangerous: true},
		},
		{
			name: "PolkitRuleResult", modelsVal: models.PolkitRuleResult{}, scannerVal: scanners.PolkitRuleResult{},
			sampleVal: models.PolkitRuleResult{FilePath: "/etc/polkit-1/rules.d/10-admin.rules", Action: "*", Authorized: "polkit.Result.YES", IsDangerous: true, Reason: "Unconditional YES", Remediation: "Restrict group", ComplianceTag: "CIS-5.3.1"},
		},
		{
			name: "ProcessResult", modelsVal: models.ProcessResult{}, scannerVal: scanners.ProcessResult{},
			sampleVal: models.ProcessResult{PID: 1042, User: "root", UID: 0, Command: "/usr/local/bin/backup.sh", IsDangerous: true, Reason: "Writable binary", EnvSecrets: []string{"SECRET=1"}},
		},
		{
			name: "PtraceScopeResult", modelsVal: models.PtraceScopeResult{}, scannerVal: scanners.PtraceScopeResult{},
			sampleVal: models.PtraceScopeResult{Scope: 0, IsDangerous: true, Reason: "ptrace_scope is 0"},
		},
		{
			name: "KernelVulnerability", modelsVal: models.KernelVulnerability{}, scannerVal: scanners.KernelVulnerability{},
			sampleVal: models.KernelVulnerability{CVE: "CVE-2022-0847", Name: "DirtyPipe", Description: "Pipe overwrite", MinVersion: [3]int{5, 8, 0}, MaxVersion: [3]int{5, 16, 10}, FixedIn: map[string]string{"ubuntu": "5.15.0-25"}, IsCritical: true, ExploitHint: "dirtypipe", PatchStatus: "unpatched", Confidence: "high", Severity: "CRITICAL", ContainerNote: "host kernel", Remediation: "Upgrade kernel", ComplianceTag: "CIS-1.8"},
		},
		{
			name: "VersionInfo", modelsVal: models.VersionInfo{}, scannerVal: scanners.VersionInfo{},
			sampleVal: models.VersionInfo{Software: "Kernel", Version: "5.15.0", FullOutput: "Linux 5.15.0", IsDangerous: true, Vulnerabilities: []models.KernelVulnerability{{CVE: "CVE-2022-0847", Name: "DirtyPipe", MinVersion: [3]int{5, 8, 0}, MaxVersion: [3]int{5, 16, 10}, IsCritical: true}}, Remediation: "Upgrade kernel", ComplianceTag: "CIS-1.8"},
		},
		{
			name: "KernelConfigResult", modelsVal: models.KernelConfigResult{}, scannerVal: scanners.KernelConfigResult{},
			sampleVal: models.KernelConfigResult{ConfigKey: "CONFIG_STRICT_DEVMEM", Value: "n", RiskLevel: "HIGH", IsDangerous: true, Reason: "/dev/mem enabled", Remediation: "Enable CONFIG_STRICT_DEVMEM=y", ComplianceTag: "CIS-1.5.1"},
		},
		{
			name: "SysctlResult", modelsVal: models.SysctlResult{}, scannerVal: scanners.SysctlResult{},
			sampleVal: models.SysctlResult{Key: "kernel.unprivileged_userns_clone", CurrentValue: "1", ExpectedVal: "0", RiskLevel: "HIGH", Reason: "Userns enabled", ExploitHint: "unshare -U -r", Remediation: "sysctl -w", ComplianceTag: "CIS-1.5.4", IsDangerous: true},
		},
		{
			name: "LDNSSResult", modelsVal: models.LDNSSResult{}, scannerVal: scanners.LDNSSResult{},
			sampleVal: models.LDNSSResult{Path: "/etc/ld.so.conf.d/custom.conf", RiskLevel: "CRITICAL", Reason: "Writable linker path", ExploitHint: "ldconfig", Remediation: "chmod 0755", ComplianceTag: "CIS-1.5.3", IsDangerous: true},
		},
		{
			name: "ModprobeResult", modelsVal: models.ModprobeResult{}, scannerVal: scanners.ModprobeResult{},
			sampleVal: models.ModprobeResult{Path: "/etc/modprobe.d/custom.conf", Directive: "install dummy /tmp/pwn.sh", RiskLevel: "CRITICAL", Reason: "Writable modprobe hook", ExploitHint: "modprobe dummy", Remediation: "chmod 0644", ComplianceTag: "CIS-1.1.1", IsDangerous: true},
		},
	}
}

func networkParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "NetworkConnectionResult", modelsVal: models.NetworkConnectionResult{}, scannerVal: scanners.NetworkConnectionResult{},
			sampleVal: models.NetworkConnectionResult{Protocol: "tcp", LocalAddr: "127.0.0.1", LocalPort: 6379, RemoteAddr: "0.0.0.0", RemotePort: 0, State: "LISTEN", PID: 1042, ProcessName: "redis-server", IsDangerous: true, RiskLevel: "HIGH", Reason: "Internal loopback listener", Remediation: "Bind with auth", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "NFSExportResult", modelsVal: models.NFSExportResult{}, scannerVal: scanners.NFSExportResult{},
			sampleVal: models.NFSExportResult{Path: "/srv/nfs", ExportedTo: "*", Options: "rw,sync,no_root_squash", HasNoRootSquash: true, HasNoAllSquash: false, IsWritable: true, IsDangerous: true, RiskSummary: "CRITICAL", Remediation: "Use root_squash", ComplianceTag: "CIS-2.2.7"},
		},
		{
			name: "SocketResult", modelsVal: models.SocketResult{}, scannerVal: scanners.SocketResult{},
			sampleVal: models.SocketResult{Path: "/var/run/custom.sock", Owner: "root", OwnerUID: 0, Permissions: "srwxrwxrwx", IsWritable: true, IsDangerous: true, Service: "customd", Remediation: "chmod 0660", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "CloudMetaResult", modelsVal: models.CloudMetaResult{}, scannerVal: scanners.CloudMetaResult{},
			sampleVal: models.CloudMetaResult{Provider: "Kubernetes", Path: "/var/run/secrets/kubernetes.io/serviceaccount/token", RiskLevel: "CRITICAL", Reason: "Readable K8s SA token", TokenSnippet: "eyJhbGci...", ExploitHint: "kubectl --token", Remediation: "automountServiceAccountToken: false", ComplianceTag: "CIS-K8S-5.1.6", IsDangerous: true},
		},
	}
}

func credentialsParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "SensitiveFileResult", modelsVal: models.SensitiveFileResult{}, scannerVal: scanners.SensitiveFileResult{},
			sampleVal: models.SensitiveFileResult{Path: "/home/tester/.aws/credentials", Type: "AWS Credentials", RiskLevel: "CRITICAL", Remediation: "chmod 0600", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "SensitiveContentResult", modelsVal: models.SensitiveContentResult{}, scannerVal: scanners.SensitiveContentResult{},
			sampleVal: models.SensitiveContentResult{Path: "/var/www/html/.env", Snippet: "DB_PASSWORD=secret", Remediation: "Use secret manager", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "SudoPrivilegeResult", modelsVal: models.SudoPrivilegeResult{}, scannerVal: scanners.SudoPrivilegeResult{},
			sampleVal: models.SudoPrivilegeResult{Command: "(ALL) NOPASSWD: /usr/bin/vim", RunAs: "root", NoPassword: true, IsDangerous: true, HasSetEnv: true, HasLDPreload: true, RiskLevel: "CRITICAL", Reason: "NOPASSWD GTFOBins", Remediation: "Remove NOPASSWD", ComplianceTag: "CIS-5.3.3"},
		},
		{
			name: "SudoTokenResult", modelsVal: models.SudoTokenResult{}, scannerVal: scanners.SudoTokenResult{},
			sampleVal: models.SudoTokenResult{Vector: "PtraceTTY", Path: "/run/sudo/ts/tester", RiskLevel: "CRITICAL", IsDangerous: true, Reason: "Active sudo ticket", ExploitHint: "sudo_inject", Remediation: "Set timestamp_timeout=0", ComplianceTag: "CIS-5.3.6"},
		},
		{
			name: "SudoersDropinResult", modelsVal: models.SudoersDropinResult{}, scannerVal: scanners.SudoersDropinResult{},
			sampleVal: models.SudoersDropinResult{Path: "/etc/sudoers.d/90-cloud-init-users", RiskLevel: "CRITICAL", Reason: "Writable sudoers drop-in", ExploitHint: "echo >> 90-cloud-init-users", Remediation: "chmod 0440", ComplianceTag: "CIS-5.3.2", IsDangerous: true},
		},
		{
			name: "SSHKeyResult", modelsVal: models.SSHKeyResult{}, scannerVal: scanners.SSHKeyResult{},
			sampleVal: models.SSHKeyResult{Path: "/root/.ssh/authorized_keys", Type: "WritableAuthorizedKeys", TargetUser: "root", IsDangerous: true, Reason: "Writable authorized_keys", Preview: "ssh-ed25519 AAAA...", Remediation: "chmod 0600", ComplianceTag: "CIS-5.2.1"},
		},
		{
			name: "HistorySecretResult", modelsVal: models.HistorySecretResult{}, scannerVal: scanners.HistorySecretResult{},
			sampleVal: models.HistorySecretResult{User: "tester", HistoryFile: "/home/tester/.bash_history", LineNumber: 12, Command: "mysql -u root -pSecret", RiskLevel: "HIGH", Reason: "Inline password", Remediation: "Clear history", ComplianceTag: "CIS-6.2.10"},
		},
		{
			name: "PAMResult", modelsVal: models.PAMResult{}, scannerVal: scanners.PAMResult{},
			sampleVal: models.PAMResult{Path: "/etc/pam.d/common-auth", Type: "pam_exec", RiskLevel: "CRITICAL", Reason: "Writable pam_exec script", ExploitHint: "su -", Remediation: "chmod 0755", ComplianceTag: "CIS-5.4.1", IsDangerous: true},
		},
		{
			name: "GroupResult", modelsVal: models.GroupResult{}, scannerVal: scanners.GroupResult{},
			sampleVal: models.GroupResult{GroupName: "docker", IsDangerous: true, Reason: "Docker group membership", ExploitHint: "docker run -v /:/mnt", Remediation: "gpasswd -d tester docker", ComplianceTag: "CIS-Docker-1.1"},
		},
		{
			name: "SessionHijackResult", modelsVal: models.SessionHijackResult{}, scannerVal: scanners.SessionHijackResult{},
			sampleVal: models.SessionHijackResult{Path: "/tmp/tmux-0/default", TargetUser: "root", IsDangerous: true, Reason: "Writable tmux socket", Remediation: "chmod 0700", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "XAuthorityResult", modelsVal: models.XAuthorityResult{}, scannerVal: scanners.XAuthorityResult{},
			sampleVal: models.XAuthorityResult{Path: "/root/.Xauthority", TargetUser: "root", IsDangerous: true, Reason: "Readable XAuthority", Remediation: "chmod 0600", ComplianceTag: "CIS-6.1.10"},
		},
		{
			name: "ProcEnvResult", modelsVal: models.ProcEnvResult{}, scannerVal: scanners.ProcEnvResult{},
			sampleVal: models.ProcEnvResult{PID: 1042, ProcessName: "backup.sh", Key: "AWS_SECRET_ACCESS_KEY", ValueSample: "AKIA...99", RiskLevel: "CRITICAL", Reason: "Secret in /proc/environ", ExploitHint: "strings /proc/1042/environ", Remediation: "Use secret file", ComplianceTag: "CIS-6.2.10", IsDangerous: true},
		},
		{
			name: "ShellRCResult", modelsVal: models.ShellRCResult{}, scannerVal: scanners.ShellRCResult{},
			sampleVal: models.ShellRCResult{Path: "/root/.bashrc", RiskLevel: "CRITICAL", Reason: "Root .bashrc sources writable file", ExploitHint: "echo >> /opt/env.sh", Remediation: "chmod 0644", ComplianceTag: "CIS-6.2.8", IsDangerous: true},
		},
	}
}

func containersParityPairs() []structParityPair {
	return []structParityPair{
		{
			name: "ContainerEscapeResult", modelsVal: models.ContainerEscapeResult{}, scannerVal: scanners.ContainerEscapeResult{},
			sampleVal: models.ContainerEscapeResult{Vector: "PrivilegedContainer", IsDangerous: true, Reason: "CAP_SYS_ADMIN container", Remediation: "Drop --privileged", ComplianceTag: "CIS-Docker-5.4"},
		},
		{
			name: "DBusPolicyResult", modelsVal: models.DBusPolicyResult{}, scannerVal: scanners.DBusPolicyResult{},
			sampleVal: models.DBusPolicyResult{ConfigFile: "/etc/dbus-1/system.d/org.custom.conf", ServiceName: "org.custom.Admin", RiskLevel: "CRITICAL", IsDangerous: true, ServiceRunning: true, AllowRules: []string{"<allow/>"}, ExploitHint: "dbus-send", CVENote: "Wildcard allow", Reason: "Unrestricted D-Bus policy", Remediation: "Restrict context", ComplianceTag: "CIS-2.2.1"},
		},
		{
			name: "SubUIDResult", modelsVal: models.SubUIDResult{}, scannerVal: scanners.SubUIDResult{},
			sampleVal: models.SubUIDResult{Type: "subuid", TargetUser: "tester", StartID: 100000, Count: 65536, RiskLevel: "MEDIUM", Reason: "SubUID delegation", ExploitHint: "newuidmap", Remediation: "Remove /etc/subuid entry", ComplianceTag: "CIS-5.4.4", IsDangerous: true},
		},
		{
			name: "SnapAuditResult", modelsVal: models.SnapAuditResult{}, scannerVal: scanners.SnapAuditResult{},
			sampleVal: models.SnapAuditResult{Path: "/usr/lib/snapd/snap-confine", Binary: "snap-confine", Version: "2.54.2", RiskLevel: "CRITICAL", Reason: "Vulnerable snap-confine", CVE: "CVE-2021-44731", ExploitHint: "oh-my-oh-snap", Remediation: "Upgrade snapd", ComplianceTag: "CIS-1.8", IsDangerous: true},
		},
		{
			name: "DockerSocketResult", modelsVal: models.DockerSocketResult{}, scannerVal: scanners.DockerSocketResult{},
			sampleVal: models.DockerSocketResult{Path: "/var/run/docker.sock", Type: "DockerDaemonSocket", SocketOwnerUID: 0, SocketOwnerGID: 999, RiskLevel: "CRITICAL", Reason: "Writable Docker socket", ExploitHint: "docker -H unix:///var/run/docker.sock", Remediation: "chmod 0660", ComplianceTag: "CIS-Docker-3.16", IsDangerous: true},
		},
	}
}

// TestT1_1_2_T1_1_9_ModelsPureLeafImportGraph verifies that talaria/models has zero imports
// of scanners/core/cmd (leaf package) and that talaria/scanners imports talaria/models (T1.1.2, T1.1.9).
func TestT1_1_2_T1_1_9_ModelsPureLeafImportGraph(t *testing.T) {
	snap, err := testutil.BuildImportGraphSnapshot(testutil.RepoRoot(t))
	if err != nil {
		t.Fatalf("T1.1.2/T1.1.9: BuildImportGraphSnapshot failed: %v", err)
	}
	if snap.DocumentedViolation != "" {
		t.Fatalf("T1.1.2: expected zero documented import violations after M04, got %q", snap.DocumentedViolation)
	}

	foundModels, foundScanners := false, false
	for _, pkg := range snap.Packages {
		switch pkg.Package {
		case "talaria/models":
			foundModels = true
			if len(pkg.DirectTalaria) != 0 {
				t.Errorf("T1.1.2/T1.1.9: expected talaria/models to have 0 talaria/* imports (leaf), got %v", pkg.DirectTalaria)
			}
		case "talaria/scanners":
			foundScanners = true
			hasModels := false
			for _, imp := range pkg.DirectTalaria {
				if imp == "talaria/models" {
					hasModels = true
				}
				if imp == "talaria/core" || imp == "talaria/cmd" {
					t.Errorf("T1.1.9: forbidden import from talaria/scanners: %s", imp)
				}
			}
			if !hasModels {
				t.Errorf("T1.1.9: expected talaria/scanners to import talaria/models")
			}
		}
	}
	if !foundModels || !foundScanners {
		t.Fatalf("T1.1.9: missing package entry (models=%v, scanners=%v)", foundModels, foundScanners)
	}
}

// TestT1_1_5_T1_1_7_CompileTimeAliasIdentityAndReflectionPkgPath verifies compile-time type
// identity between scanners.X and models.X (T1.1.5) and verifies that reflect.TypeOf resolves
// every result struct to talaria/models (T1.1.7).
func TestT1_1_5_T1_1_7_CompileTimeAliasIdentityAndReflectionPkgPath(t *testing.T) {
	// Compile-time bidirectional assignment check on representative types across all 5 domains.
	var (
		_ models.SUIDResult              = scanners.SUIDResult{}
		_ scanners.SUIDResult            = models.SUIDResult{}
		_ models.VersionInfo             = scanners.VersionInfo{}
		_ models.KernelVulnerability     = scanners.KernelVulnerability{}
		_ models.NetworkConnectionResult = scanners.NetworkConnectionResult{}
		_ models.SensitiveFileResult     = scanners.SensitiveFileResult{}
		_ models.DockerSocketResult      = scanners.DockerSocketResult{}
	)

	allPairs := append(append(append(append(
		filesystemParityPairs(), systemParityPairs()...), networkParityPairs()...), credentialsParityPairs()...), containersParityPairs()...)
	for _, p := range allPairs {
		mt := reflect.TypeOf(p.modelsVal)
		st := reflect.TypeOf(p.scannerVal)
		if mt != st {
			t.Errorf("T1.1.5 (%s): reflect.Type mismatch: %v != %v", p.name, mt, st)
		}
		if !strings.HasSuffix(mt.PkgPath(), "/models") {
			t.Errorf("T1.1.7 (%s): expected PkgPath ending in /models, got %q", p.name, mt.PkgPath())
		}
	}
}

// TestT1_1_6_NoMethodsDeclaredOnResultTypesInScanners parses all scanners/*.go files via go/ast
// and verifies that zero methods are declared on result types in scanners/ (T1.1.6, Decision D2).
func TestT1_1_6_NoMethodsDeclaredOnResultTypesInScanners(t *testing.T) {
	scannersDir := filepath.Join(testutil.RepoRoot(t), "scanners")
	entries, err := os.ReadDir(scannersDir)
	if err != nil {
		t.Fatalf("T1.1.6: ReadDir(%s) failed: %v", scannersDir, err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		fullPath := filepath.Join(scannersDir, e.Name())
		node, parseErr := parser.ParseFile(fset, fullPath, nil, 0)
		if parseErr != nil {
			t.Fatalf("T1.1.6: ParseFile(%s) failed: %v", fullPath, parseErr)
		}
		for _, decl := range node.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) == 0 {
				continue
			}
			recvName := extractReceiverTypeName(fn.Recv.List[0].Type)
			if strings.HasSuffix(recvName, "Result") || recvName == "VersionInfo" || recvName == "KernelVulnerability" {
				t.Errorf("T1.1.6: forbidden method %s declared on result type %s in scanners/%s",
					fn.Name.Name, recvName, e.Name())
			}
		}
	}
}

func extractReceiverTypeName(expr ast.Expr) string {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

// TestT1_1_11_NewRefactorFilesInCmdAndCoreUseModelsResultTypes verifies Decision D2:
// new files added in cmd/ and core/ during the refactor reference models.X rather than scanners.X
// for finding result types (T1.1.11).
func TestT1_1_11_NewRefactorFilesInCmdAndCoreUseModelsResultTypes(t *testing.T) {
	root := testutil.RepoRoot(t)
	newFiles := []string{
		"cmd/counter_golden_test.go",
		"cmd/report_golden_test.go",
		"cmd/completeness_meta_test.go",
		"cmd/diff_table_completeness_test.go",
		"core/chain_graph_golden_test.go",
		"core/chain_registry_snapshot_test.go",
	}
	fset := token.NewFileSet()
	for _, rel := range newFiles {
		full := filepath.Join(root, filepath.FromSlash(rel))
		node, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("T1.1.11: ParseFile(%s) failed: %v", rel, err)
		}
		ast.Inspect(node, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || pkgIdent.Name != "scanners" {
				return true
			}
			sym := sel.Sel.Name
			if strings.HasSuffix(sym, "Result") || sym == "VersionInfo" || sym == "KernelVulnerability" {
				t.Errorf("T1.1.11: %s references scanners.%s instead of models.%s (Decision D2)", rel, sym, sym)
			}
			return true
		})
	}
}
