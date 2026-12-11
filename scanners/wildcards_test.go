package scanners

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHasWildcardCall(t *testing.T) {
	cases := []struct {
		line     string
		cmd      string
		expected bool
	}{
		{"tar -czf /tmp/backup.tar.gz *", "tar", true},
		{"tar cf archive.tar /var/log/*", "tar", true},
		{"rsync -av * /opt/backup/", "rsync", true},
		{"chmod 777 *", "chmod", true},
		{"chown www-data:www-data *", "chown", true},
		{"zip -r backup.zip *", "zip", true},
		{"7z a archive.7z *", "7z", true},
		{"echo *", "tar", false},
		{"tar -czf backup.tar.gz file1 file2", "tar", false},
		{"# tar -czf backup.tar.gz *", "tar", false},
		{"echo hello; tar -czf backup.tar.gz *", "tar", true},
		// Quoted and flag wildcards (neg-cron-quoted)
		{"tar -czf /tmp/backup.tgz '*.log'", "tar", false},
		{`tar -czf /tmp/backup.tgz "*"`, "tar", false},
		{`rsync -av "*.tmp" /dst/`, "rsync", false},
		{`tar -czf /tmp/backup.tgz \*`, "tar", false},
		{"tar -czf /tmp/backup.tgz --exclude=*.log /etc/hosts", "tar", false},
		{"tar -czf /tmp/backup.tgz --exclude='*.log' /etc/hosts", "tar", false},
		{"rsync -av --exclude=*.tmp /src/ /dst/", "rsync", false},
		{"tar -czf /tmp/backup.tgz --exclude=*.log *", "tar", true},
		{"/bin/tar -czf /tmp/backup.tgz *", "tar", true},
		{"LC_ALL=C tar -czf /tmp/backup.tgz *", "tar", true},
		{"tar -czf /tmp/backup.tgz /etc/hosts; rm -f /tmp/*", "tar", false},
		{`echo "tar -czf /tmp/backup.tgz *"`, "tar", false},
	}

	for _, tc := range cases {
		actual := hasWildcardCall(tc.line, tc.cmd)
		if actual != tc.expected {
			t.Errorf("hasWildcardCall(%q, %q) = %v; want %v", tc.line, tc.cmd, actual, tc.expected)
		}
	}
}

func TestInspectScriptContent(t *testing.T) {
	tmpDir := t.TempDir()
	scriptPath := filepath.Join(tmpDir, "backup.sh")
	scriptContent := `#!/bin/bash
cd /tmp
tar -czf backup.tar.gz *
`
	if err := os.WriteFile(scriptPath, []byte(scriptContent), 0755); err != nil {
		t.Fatalf("Failed to write test script: %v", err)
	}

	var results []WildcardResult
	seen := make(map[string]bool)
	inspectScriptContent("/etc/crontab", scriptPath, "", GetUserContext(), &results, seen)

	if len(results) != 1 {
		t.Fatalf("Expected 1 wildcard result, got %d", len(results))
	}

	res := results[0]
	if res.VulnerableCmd != "tar" {
		t.Errorf("Expected VulnerableCmd 'tar', got %q", res.VulnerableCmd)
	}
	if res.WorkingDir != "/tmp" {
		t.Errorf("Expected WorkingDir '/tmp', got %q", res.WorkingDir)
	}
	if res.RiskLevel != "CRITICAL" && res.RiskLevel != "HIGH" {
		t.Errorf("Expected CRITICAL or HIGH risk level, got %q", res.RiskLevel)
	}
}

func TestExtractScriptPath(t *testing.T) {
	cases := []struct {
		cmd      string
		expected string
	}{
		{"/bin/bash /opt/scripts/backup.sh", "/opt/scripts/backup.sh"},
		{"sh /root/backup.sh", "/root/backup.sh"},
		{"/usr/local/bin/run_job.sh", "/usr/local/bin/run_job.sh"},
		{"ls -la /tmp", ""},
	}

	for _, tc := range cases {
		actual := extractScriptPath(tc.cmd)
		if actual != tc.expected {
			t.Errorf("extractScriptPath(%q) = %q; want %q", tc.cmd, actual, tc.expected)
		}
	}
}

func TestWildcardDirectoryWritabilityBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable")
	if err := os.Mkdir(writableDir, 0777); err != nil {
		t.Fatalf("mkdir writable: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("chmod writable: %v", err)
	}
	roDir := filepath.Join(tmpDir, "readonly")
	if err := os.Mkdir(roDir, 0555); err != nil {
		t.Fatalf("mkdir readonly: %v", err)
	}

	testerCtx := &UserContext{UID: 1000, GID: 1000, Username: "tester", GIDs: map[int]bool{1000: true}}
	cronDir := filepath.Join(tmpDir, "cron.d")
	if err := os.Mkdir(cronDir, 0755); err != nil {
		t.Fatalf("mkdir cron.d: %v", err)
	}

	posCron := filepath.Join(cronDir, "pos")
	if err := os.WriteFile(posCron, []byte("* * * * * root cd "+writableDir+" && tar -czf /tmp/out.tgz *\n"), 0644); err != nil {
		t.Fatalf("write pos cron: %v", err)
	}
	var posResults []WildcardResult
	inspectCronOrScriptFile(posCron, testerCtx, &posResults, make(map[string]bool))
	if len(posResults) != 1 || !posResults[0].IsDangerous || !posResults[0].IsWritableDir || posResults[0].RiskLevel != "CRITICAL" {
		t.Fatalf("expected 1 CRITICAL writable wildcard result, got %+v", posResults)
	}

	// neg-cron-wild-root & neg-cron-wild-ro: non-writable dirs must not be emitted
	negCron := filepath.Join(cronDir, "neg")
	negContent := "* * * * * root cd " + roDir + " && tar -czf /tmp/out.tgz *\n" +
		"* * * * * root tar -czf /tmp/out.tgz /etc/*\n" +
		"* * * * * root cd " + writableDir + " && tar -czf /tmp/out.tgz '*.log' --exclude=*.tmp\n"
	if err := os.WriteFile(negCron, []byte(negContent), 0644); err != nil {
		t.Fatalf("write neg cron: %v", err)
	}
	var negResults []WildcardResult
	inspectCronOrScriptFile(negCron, testerCtx, &negResults, make(map[string]bool))
	if len(negResults) != 0 {
		t.Fatalf("expected 0 results for non-writable / quoted wildcard boundaries, got %+v", negResults)
	}
}

func TestWildcardCronUserOwnership(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable")
	if err := os.Mkdir(writableDir, 0777); err != nil {
		t.Fatalf("mkdir writable: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("chmod writable: %v", err)
	}
	testerCtx := &UserContext{UID: 1000, GID: 1000, Username: "tester", GIDs: map[int]bool{1000: true}}

	// System cron: /etc/cron.d/* with tester vs root
	cronDir := filepath.Join(tmpDir, "cron.d")
	if err := os.Mkdir(cronDir, 0755); err != nil {
		t.Fatalf("mkdir cron.d: %v", err)
	}
	sysCron := filepath.Join(cronDir, "jobs")
	sysContent := "* * * * * tester cd " + writableDir + " && tar -czf /tmp/self.tgz *\n" +
		"@daily tester cd " + writableDir + " && zip -r /tmp/self.zip *\n" +
		"* * * * * root cd " + writableDir + " && tar -czf /tmp/root.tgz *\n"
	if err := os.WriteFile(sysCron, []byte(sysContent), 0644); err != nil {
		t.Fatalf("write sysCron: %v", err)
	}
	var sysResults []WildcardResult
	inspectCronOrScriptFile(sysCron, testerCtx, &sysResults, make(map[string]bool))
	if len(sysResults) != 1 || sysResults[0].Command != "cd "+writableDir+" && tar -czf /tmp/root.tgz *" {
		t.Fatalf("expected only root cron result, got %+v", sysResults)
	}

	// User spool cron: /var/spool/cron/crontabs/tester vs root
	spoolDir := filepath.Join(tmpDir, "var", "spool", "cron", "crontabs")
	if err := os.MkdirAll(spoolDir, 0755); err != nil {
		t.Fatalf("mkdir spoolDir: %v", err)
	}
	testerSpool := filepath.Join(spoolDir, "tester")
	if err := os.WriteFile(testerSpool, []byte("* * * * * cd "+writableDir+" && tar -czf /tmp/self.tgz *\n"), 0644); err != nil {
		t.Fatalf("write testerSpool: %v", err)
	}
	var testerSpoolRes []WildcardResult
	inspectCronOrScriptFile(testerSpool, testerCtx, &testerSpoolRes, make(map[string]bool))
	if len(testerSpoolRes) != 0 {
		t.Fatalf("expected 0 results for self user spool cron, got %+v", testerSpoolRes)
	}

	rootSpool := filepath.Join(spoolDir, "root")
	if err := os.WriteFile(rootSpool, []byte("* * * * * cd "+writableDir+" && tar -czf /tmp/root.tgz *\n"), 0644); err != nil {
		t.Fatalf("write rootSpool: %v", err)
	}
	var rootSpoolRes []WildcardResult
	inspectCronOrScriptFile(rootSpool, testerCtx, &rootSpoolRes, make(map[string]bool))
	if len(rootSpoolRes) != 1 {
		t.Fatalf("expected 1 result for root spool cron, got %+v", rootSpoolRes)
	}
}

func TestWildcardSystemdServiceUser(t *testing.T) {
	tmpDir := t.TempDir()
	writableDir := filepath.Join(tmpDir, "writable")
	if err := os.Mkdir(writableDir, 0777); err != nil {
		t.Fatalf("mkdir writable: %v", err)
	}
	if err := os.Chmod(writableDir, 0777); err != nil {
		t.Fatalf("chmod writable: %v", err)
	}
	roDir := filepath.Join(tmpDir, "readonly")
	if err := os.Mkdir(roDir, 0555); err != nil {
		t.Fatalf("mkdir readonly: %v", err)
	}
	testerCtx := &UserContext{UID: 1000, GID: 1000, Username: "tester", GIDs: map[int]bool{1000: true}}

	// Negative: User=tester cannot escalate to self
	selfUnit := filepath.Join(tmpDir, "self.service")
	selfContent := "[Unit]\nDescription=Self service\n[Service]\nUser=tester\nWorkingDirectory=" + writableDir + "\nExecStart=/bin/tar -czf /tmp/out.tgz *\n"
	if err := os.WriteFile(selfUnit, []byte(selfContent), 0644); err != nil {
		t.Fatalf("write selfUnit: %v", err)
	}
	var selfRes []WildcardResult
	inspectServiceFile(selfUnit, testerCtx, &selfRes, make(map[string]bool))
	if len(selfRes) != 0 {
		t.Fatalf("expected 0 results for User=tester service, got %+v", selfRes)
	}

	// Negative: User=root but non-writable WorkingDirectory
	roUnit := filepath.Join(tmpDir, "ro.service")
	roContent := "[Service]\nUser=root\nWorkingDirectory=" + roDir + "\nExecStart=/bin/tar -czf /tmp/out.tgz *\n"
	if err := os.WriteFile(roUnit, []byte(roContent), 0644); err != nil {
		t.Fatalf("write roUnit: %v", err)
	}
	var roRes []WildcardResult
	inspectServiceFile(roUnit, testerCtx, &roRes, make(map[string]bool))
	if len(roRes) != 0 {
		t.Fatalf("expected 0 results for non-writable WorkingDirectory service, got %+v", roRes)
	}

	// Positive: User=root (or omitted) with writable WorkingDirectory
	posUnit := filepath.Join(tmpDir, "pos.service")
	posContent := "[Service]\nUser=root\nWorkingDirectory=" + writableDir + "\nExecStart=-/bin/tar -czf /tmp/out.tgz *\n"
	if err := os.WriteFile(posUnit, []byte(posContent), 0644); err != nil {
		t.Fatalf("write posUnit: %v", err)
	}
	var posRes []WildcardResult
	inspectServiceFile(posUnit, testerCtx, &posRes, make(map[string]bool))
	if len(posRes) != 1 || posRes[0].VulnerableCmd != "tar" || !posRes[0].IsWritableDir {
		t.Fatalf("expected 1 positive result for root service, got %+v", posRes)
	}
}
