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
	pairs := filesystemParityPairs()
	if len(pairs) != 15 {
		t.Fatalf("T1.1.3: expected 15 filesystem finding types in M04.1, got %d", len(pairs))
	}
	for _, p := range pairs {
		assertStructLayoutParity(t, p.name, reflect.TypeOf(p.modelsVal), reflect.TypeOf(p.scannerVal))
		assertJSONRoundTrip(t, p.name, p.sampleVal)
	}
}
