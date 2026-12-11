package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistory(t *testing.T) {
	t.Run("T0.5.1_Positive_AuditHistoryLine", testHistoryPositiveAuditHistoryLine)
	t.Run("T0.5.1_Positive_ScanHistoryFiles", testHistoryPositiveScanHistoryFiles)
	t.Run("T0.5.2_NegativeBoundary_FPGuards", testHistoryNegativeBoundaryFPGuards)
	t.Run("T0.5.3_EmptyAndMissingFile", testHistoryEmptyAndMissingFile)
	t.Run("T0.5.4_MalformedAndBinaryGarbage", testHistoryMalformedAndBinaryGarbage)
	t.Run("T0.5.5_LongLine64KiBRegression", testHistoryLongLine64KiBRegression)
	t.Run("T0.5.6_PermissionDenied", testHistoryPermissionDenied)
	t.Run("T0.5.7_SymlinkHandling", testHistorySymlinkHandling)
	t.Run("T0.5.8_HostSmokeTest", testHistoryHostSmokeTest)
	t.Run("T0.5.9_DACAndMasking", testHistoryDACAndMasking)
	t.Run("T0.5.10_ResultLevelGolden", testHistoryResultLevelGolden)
	t.Run("T3.0_IsNumericOrPort", testHistoryNumericOrPort)
	t.Run("T3.0_AllowedCliPassContext", testHistoryAllowedCliPassContext)
	t.Run("T3.0_MatchHistorySecret", testHistoryMatchSecret)
	t.Run("T3.0_BenignHistoryMatch", testHistoryBenignMatch)
	t.Run("T3.0_T3.1.B9_EdgeAndVectors", testHistoryT30AndT31B9)
	t.Run("ZshExtendedHistory", testHistoryZshExtendedHistory)
	t.Run("ScanHistoryFilesInternal", testHistoryScanHistoryFilesInternal)
}

func setupHistoryTestUser(t *testing.T, tmpDir string) {
	t.Helper()
	_ = CachedSystemUsers()
	origUsers := cachedSystemUser
	cachedSystemUser = []SystemUserInfo{
		{Username: "testuser", HomeDir: tmpDir},
	}
	t.Cleanup(func() {
		cachedSystemUser = origUsers
	})
}

func normalizeHistoryResult(r HistorySecretResult, tmpDir string) HistorySecretResult {
	norm := r
	for _, td := range []string{tmpDir, filepath.Clean(tmpDir)} {
		norm.HistoryFile = strings.ReplaceAll(norm.HistoryFile, td, "<TEMP>")
		norm.Remediation = strings.ReplaceAll(norm.Remediation, td, "<TEMP>")
	}
	return norm
}

func testHistoryPositiveAuditHistoryLine(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	cases := []struct {
		line       string
		wantReason string
	}{
		{
			line:       "export AWS_KEY=" + "AKIA" + "IOSFODNN7EXAMPLE",
			wantReason: "Discovered AWS Access Key ID in shell history",
		},
		{
			line:       "curl -H 'Authorization: Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + ".xyz' https://api",
			wantReason: "Discovered HTTP Bearer Token in shell history",
		},
		{
			line:       "export DB_PASS=\"SuperSecretPassword987!\"",
			wantReason: "Discovered hardcoded password or credential assignment in shell history",
		},
		{
			line:       "mysql -u root password=simple_pw",
			wantReason: "Discovered hardcoded password or credential assignment in shell history",
		},
		{
			line:       "mysql -u root -pUltraSecretPwd2026!",
			wantReason: "Discovered credentials passed as CLI argument in shell history",
		},
		{
			line:       "psql " + "postgresql://" + "dbuser:MyDatabaseSecretPass123" + "@localhost:5432/prod",
			wantReason: "Discovered database credentials in command execution history",
		},
		{
			line:       "mongodb://" + "appuser:SecretMongoPass999" + "@cluster0.mongodb.net/testdb",
			wantReason: "Discovered database credentials in command execution history",
		},
	}

	for _, tc := range cases {
		res := auditHistoryLine(tc.line, "testuser", "/home/test/.bash_history", 42)
		if res == nil {
			t.Fatalf("expected finding for line %q, got nil", tc.line)
		}
		if res.Reason != tc.wantReason {
			t.Errorf("line %q: unexpected reason %q, want %q", tc.line, res.Reason, tc.wantReason)
		}
		if res.RiskLevel != "CRITICAL" {
			t.Errorf("line %q: unexpected risk level %q, want CRITICAL", tc.line, res.RiskLevel)
		}
	}
}

func testHistoryPositiveScanHistoryFiles(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	files := map[string]string{
		".bash_history": "export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE\n",
		".zsh_history":  "curl -H 'Authorization: Bearer secret_bearer_token_12345' https://api\n",
		".sh_history":   "export SECRET_TOKEN=\"SuperSecretTokenVal9876!\"\n",
		".nano_history": "mysqldump -u root -pMySqlDumpPass999!\n",
	}

	for name, content := range files {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatalf("failed to write %s: %v", p, err)
		}
	}

	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles returned unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(results))
	}
}

func testHistoryNegativeBoundaryFPGuards(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	negatives := []string{
		"# export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
		"# password=\"SuperSecretPassword987!\"",
		"   \t   \n",
		"export DB_PASS=$MY_PASSWORD",
		"export DB_PASS=\\$MY_PASSWORD",
		"export password=admin",
		"export token=test",
		"ssh -p 22 user@remote",
		"docker run -p 8080:80 nginx",
		"curl -p 3000 http://localhost",
		"ls -p /home",
		"gcc -p source.c",
		"tar -p -cvf archive.tar dir",
		"export password=changeme",
		"export password=password",
		"export token=dummy",
		"export key=example",
	}

	for _, line := range negatives {
		res := auditHistoryLine(line, "testuser", "/home/test/.bash_history", 1)
		if res != nil {
			t.Errorf("expected no finding for negative line %q, got: %+v", line, res)
		}
	}
}

func testHistoryEmptyAndMissingFile(t *testing.T) {
	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	// Subtest 1: Directory exists but no history files exist
	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("unexpected error on missing history files: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results on missing history files, got %d", len(results))
	}

	// Subtest 2: History files exist but are empty (0 bytes)
	for _, name := range []string{".bash_history", ".zsh_history"} {
		p := filepath.Join(tmpDir, name)
		if err := os.WriteFile(p, []byte(""), 0600); err != nil {
			t.Fatalf("failed to create empty file %s: %v", p, err)
		}
	}
	results, err = ScanHistoryFiles()
	if err != nil {
		t.Fatalf("unexpected error on empty history files: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results on empty history files, got %d", len(results))
	}
}

func testHistoryMalformedAndBinaryGarbage(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	// Binary garbage and unterminated constructs
	var buf bytes.Buffer
	buf.WriteString("\x00\xff\xfe\x01\x02\x03\n")
	buf.WriteString("export password=\"unterminated_quote_value_at_eof\n")
	buf.WriteString("export password=SecretP@ssword123!\r\n")
	buf.WriteString("mysql -u root -pP@sswordContinuation! \\\n")

	p := filepath.Join(tmpDir, ".bash_history")
	if err := os.WriteFile(p, buf.Bytes(), 0600); err != nil {
		t.Fatalf("failed to write malformed history: %v", err)
	}

	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles returned error on malformed input: %v", err)
	}
	if len(results) == 0 {
		t.Fatalf("expected at least 1 valid finding from malformed input file, got 0")
	}
}

func testHistoryLongLine64KiBRegression(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	// Line 1: 70 KiB line (> 64 KiB buffer)
	longLine := strings.Repeat("echo 'a very long safe log statement'; ", 1800) + "\n"
	secretLine := "export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE\n"
	longLine2 := strings.Repeat("export SAFE_VAR=safevalue;", 3000) + "\n"
	secretLine2 := "mysql -u root -pSuperSecretLongLine2026!\n"

	content := longLine + secretLine + longLine2 + secretLine2
	p := filepath.Join(tmpDir, ".bash_history")
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write long line history: %v", err)
	}

	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles failed on >64KiB lines: %v", err)
	}
	if len(results) < 2 {
		t.Fatalf("expected at least 2 findings after long lines, got %d", len(results))
	}
}

func testHistoryPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping chmod 0000 permission test when running as root")
	}
	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	p := filepath.Join(tmpDir, ".bash_history")
	if err := os.WriteFile(p, []byte("export AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE\n"), 0000); err != nil {
		t.Fatalf("failed to create unreadable file: %v", err)
	}

	// Unreadable history file must be gracefully skipped without panic or error
	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles returned unexpected error on unreadable file: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results on unreadable file, got %d", len(results))
	}
}

func testHistorySymlinkHandling(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)

	// Valid symlink pointing to actual file
	targetPath := filepath.Join(tmpDir, "real_history_file")
	if err := os.WriteFile(targetPath, []byte("export AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE\n"), 0600); err != nil {
		t.Fatalf("failed to write real target: %v", err)
	}
	bashHist := filepath.Join(tmpDir, ".bash_history")
	if err := os.Symlink(targetPath, bashHist); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	// Dangling symlink
	zshHist := filepath.Join(tmpDir, ".zsh_history")
	if err := os.Symlink(filepath.Join(tmpDir, "nonexistent_file"), zshHist); err != nil {
		t.Fatalf("failed to create dangling symlink: %v", err)
	}

	// Symlink loop
	loopA := filepath.Join(tmpDir, ".sh_history")
	loopB := filepath.Join(tmpDir, "symlink_b")
	_ = os.Symlink(loopB, loopA)
	_ = os.Symlink(loopA, loopB)

	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles error on symlinks: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result from valid symlink, got %d", len(results))
	}
}

func testHistoryHostSmokeTest(t *testing.T) {
	// Execute ScanHistoryFiles on actual host without mock user
	results, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("ScanHistoryFiles host smoke test failed: %v", err)
	}
	t.Logf("Host smoke test completed: found %d history secrets", len(results))
}

func testHistoryDACAndMasking(t *testing.T) {
	// Subtest 1: Directory instead of file
	tmpDir := t.TempDir()
	setupHistoryTestUser(t, tmpDir)
	if err := os.Mkdir(filepath.Join(tmpDir, ".bash_history"), 0755); err != nil {
		t.Fatalf("failed to create dir: %v", err)
	}
	results, err := ScanHistoryFiles()
	if err != nil || len(results) != 0 {
		t.Fatalf("expected 0 findings when history is a directory, got %d (err: %v)", len(results), err)
	}

	// Subtest 2: MaskCredentials helper
	if got := maskCredentials("key=abc", "abc"); got != "key=****" {
		t.Errorf("maskCredentials short secret: got %q, want key=****", got)
	}
	if got := maskCredentials("token=abcdef123", "abcdef123"); got != "token=abc********" {
		t.Errorf("maskCredentials long secret: got %q, want token=abc********", got)
	}

	// Subtest 3: AuditCfg.MaskSecrets integration
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = true
	defer func() { AuditCfg.MaskSecrets = origMask }()

	resMasked := auditHistoryLine("export DB_PASS=\"SuperSecretPassword987!\"", "testuser", "/tmp/.bash_history", 10)
	if resMasked == nil {
		t.Fatalf("expected finding for masked line, got nil")
	}
	if !strings.Contains(resMasked.Command, "Sup********") {
		t.Errorf("expected masked command to contain 'Sup********', got %q", resMasked.Command)
	}
	expectedRem := "history -d 10 (or clear history via 'history -c && rm /tmp/.bash_history')"
	if resMasked.Remediation != expectedRem {
		t.Errorf("unexpected remediation: got %q, want %q", resMasked.Remediation, expectedRem)
	}
	if resMasked.ComplianceTag != "CIS-Linux-5.4.3 / NIST-IA-5" {
		t.Errorf("unexpected compliance tag: %q", resMasked.ComplianceTag)
	}
}

func buildGoldenHistoryRecords(t *testing.T, tmpDir string) []HistorySecretResult {
	t.Helper()
	p := filepath.Join(tmpDir, ".bash_history")
	lines := []string{
		"export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
		"curl -H 'Authorization: Bearer secret_bearer_token_xyz123' https://api.internal",
		"export DB_PASSWORD=\"SuperSecretDatabasePassword999!\"",
		"mysql -u root -pUltraSecretMysqlPassword2026!",
		"psql " + "postgresql://" + "appuser:DatabasePasswordSecret999" + "@localhost:5432/main",
		"mysql -u root password=mysql_plain_password",
	}

	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatalf("failed to write golden history file: %v", err)
	}

	setupHistoryTestUser(t, tmpDir)

	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	rawResults, err := ScanHistoryFiles()
	if err != nil {
		t.Fatalf("failed to scan golden history files: %v", err)
	}

	var records []HistorySecretResult
	for _, r := range rawResults {
		records = append(records, normalizeHistoryResult(r, tmpDir))
	}
	return records
}

func testHistoryResultLevelGolden(t *testing.T) {
	tmpDir := t.TempDir()
	records := buildGoldenHistoryRecords(t, tmpDir)

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		t.Fatalf("failed to encode history records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_history.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}

func testHistoryNumericOrPort(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"22", true},
		{"8080", true},
		{"80:80", true},
		{"443:8443", true},
		{":", true},
		{"", false},
		{"abc", false},
		{"80a", false},
		{"pass123", false},
		{"123:pass", false},
	}
	for _, tc := range cases {
		if got := isNumericOrPort(tc.val); got != tc.want {
			t.Errorf("isNumericOrPort(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

func testHistoryAllowedCliPassContext(t *testing.T) {
	cases := []struct {
		line      string
		secretVal string
		want      bool
	}{
		{"mysql -u root -pSecret123!", "Secret123!", true},
		{"/usr/bin/mysql -u root -pSecret123!", "Secret123!", true},
		{"MYSQLDUMP -u root -pSecret123!", "Secret123!", true},
		{"psql -p Secret123!", "Secret123!", true},
		{"mysql -p 3306", "3306", false},
		{"mysql -p 3306:3306", "3306:3306", false},
		{"ssh -p 22 user@host", "22", false},
		{"ssh -p Secret123! user@host", "Secret123!", false},
		{"docker run -p 8080:80 nginx", "8080:80", false},
		{"tool --password=Secret123!", "Secret123!", true},
		{"-pSecret123!", "Secret123!", true},
		{"sudo mysql -pSecret123!", "Secret123!", false},
	}
	for _, tc := range cases {
		if got := isAllowedCliPassContext(tc.line, tc.secretVal); got != tc.want {
			t.Errorf("isAllowedCliPassContext(%q, %q) = %v, want %v", tc.line, tc.secretVal, got, tc.want)
		}
	}
}

func testHistoryMatchSecret(t *testing.T) {
	cases := []struct {
		line     string
		wantVal  string
		wantType string
		wantOK   bool
	}{
		{"export K=" + "AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "IOSFODNN7EXAMPLE", "aws_key", true},
		{"mysql -pCliPass1! password=AssignPass1! Authorization: Bearer tok123 " + "AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "IOSFODNN7EXAMPLE", "aws_key", true},
		{"mysql -pCliPass1! password=AssignPass1! Authorization: Bearer tok123", "tok123", "bearer_token", true},
		{"mysql -pCliPass1! password=AssignPass1!", "AssignPass1!", "assignment", true},
		{"mysql -pCliPass1! mysql://u:ConnPass1!@localhost/db", "CliPass1!", "cli_flag", true},
		{"ssh -p secret mysql://u:ConnPass1!@localhost/db", "", "", false},
		{"psql " + "postgresql://" + "dbuser:MyDbPass99" + "@localhost:5432/prod", "MyDbPass99", "connection", true},
		{"ls -la /tmp", "", "", false},
	}
	for _, tc := range cases {
		val, mType, _, ok := matchHistorySecret(tc.line)
		if ok != tc.wantOK || val != tc.wantVal || mType != tc.wantType {
			t.Errorf("matchHistorySecret(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.line, val, mType, ok, tc.wantVal, tc.wantType, tc.wantOK)
		}
	}
}

func testHistoryBenignMatch(t *testing.T) {
	cases := []struct {
		line      string
		secretVal string
		matchType string
		want      bool
	}{
		{"export TOKEN=", "", "assignment", true},
		{"export PASS=changeme", "changeme", "assignment", true},
		{"export PASS=abc", "abc", "assignment", true},
		{"export PASS=$MY_PASS", "$MY_PASS", "assignment", true},
		{"export PASS=\\$MY_PASS", "\\$MY_PASS", "assignment", true},
		{"export TOKEN=aaaaabbbbb", "aaaaabbbbb", "assignment", true},
		{"mysql -u root password=aaaaabbbbb", "aaaaabbbbb", "assignment", false},
		{"export TOKEN=X9#kL2$mP8qR4vZ1", "X9#kL2$mP8qR4vZ1", "assignment", false},
		{"mysql -paaaaabbbbb", "aaaaabbbbb", "cli_flag", false},
	}
	for _, tc := range cases {
		if got := isBenignHistoryMatch(tc.line, tc.secretVal, tc.matchType); got != tc.want {
			t.Errorf("isBenignHistoryMatch(%q, %q, %q) = %v, want %v",
				tc.line, tc.secretVal, tc.matchType, got, tc.want)
		}
	}
}

func testHistoryT30AndT31B9(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	cases := []struct {
		name       string
		line       string
		wantFound  bool
		wantReason string
	}{
		{"empty", "", false, ""},
		{"comment", "# export TOKEN=X9kL2mP8qR4vZ1", false, ""},
		{"tabs_spaces", "\t  \t ", false, ""},
		{"crlf", "export TOKEN=X9kL2mP8qR4vZ1\r\n", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"trailing_backslash", "mysql -u root -pSuperSecretPass99! \\\r", true, "Discovered credentials passed as CLI argument in shell history"},
		{"utf8_bom", "\xef\xbb\xbfexport TOKEN=X9kL2mP8qR4vZ1", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"long_line_gt_64k", strings.Repeat("a=b ", 20000) + "export TOKEN=X9kL2mP8qR4vZ1!", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"non_utf8_nul_benign", "echo \xff\xfe\x00\x01", false, ""},
		{"non_utf8_nul_secret", "export TOKEN=X9kL2mP8qR4vZ1\x00\xff", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"b9_mysql_p", "mysql -pUltraSecret99!", true, "Discovered credentials passed as CLI argument in shell history"},
		{"b9_curl_u_user_pass", "curl -u user:pass https://example.com", false, ""},
		{"b9_curl_u_alice_secret", "curl -u alice:SuperSecretPass99! https://example.com", false, ""},
		{"b9_curl_u_pass_key", "curl -u pass:SuperSecretPass99! https://example.com", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"b9_export_token_high_entropy", "export TOKEN=X9kL2mP8qR4vZ1w3", true, "Discovered hardcoded password or credential assignment in shell history"},
		{"b9_export_token_low_entropy", "export TOKEN=aaaaaaaaaaaa", false, ""},
		{"b9_benign_ls", "ls -la /var/log", false, ""},
	}
	for _, tc := range cases {
		res := auditHistoryLine(tc.line, "testuser", "/home/test/.bash_history", 7)
		if (res != nil) != tc.wantFound {
			t.Errorf("%s: got finding=%v (%+v), want %v", tc.name, res != nil, res, tc.wantFound)
			continue
		}
		if res != nil && res.Reason != tc.wantReason {
			t.Errorf("%s: reason=%q, want %q", tc.name, res.Reason, tc.wantReason)
		}
	}
}

func testHistoryZshExtendedHistory(t *testing.T) {
	stripCases := []struct {
		input string
		want  string
	}{
		{": 1700000000:0;mysql -u root -pSecret123", "mysql -u root -pSecret123"},
		{": 1700000000:12;  export TOKEN=abc  ", "export TOKEN=abc"},
		{": 1700000000:0;", ""},
		{": 1700000000:0;# comment", "# comment"},
		{"mysql -u root -pSecret123", "mysql -u root -pSecret123"},
		{": notdigits:0;mysql -u root -pSecret123", ": notdigits:0;mysql -u root -pSecret123"},
		{": 1700000000:abc;mysql -u root -pSecret123", ": 1700000000:abc;mysql -u root -pSecret123"},
		{": :0;mysql -u root -pSecret123", ": :0;mysql -u root -pSecret123"},
		{": 1700000000:;mysql -u root -pSecret123", ": 1700000000:;mysql -u root -pSecret123"},
		{": 1700000000:0", ": 1700000000:0"},
		{"1700000000:0;mysql -u root -pSecret123", "1700000000:0;mysql -u root -pSecret123"},
	}
	for _, tc := range stripCases {
		if got := stripZshExtendedPrefix(tc.input); got != tc.want {
			t.Errorf("stripZshExtendedPrefix(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}

	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	positives := []struct {
		line        string
		wantCommand string
		wantReason  string
	}{
		{
			line:        ": 1700000000:0;mysql -u root -pSecret123",
			wantCommand: "mysql -u root -pSecret123",
			wantReason:  "Discovered credentials passed as CLI argument in shell history",
		},
		{
			line:        ": 1700000000:5;export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
			wantCommand: "export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
			wantReason:  "Discovered AWS Access Key ID in shell history",
		},
		{
			line:        ": 1700000000:2;psql " + "postgresql://" + "dbuser:MyDbPass99!" + "@localhost:5432/prod",
			wantCommand: "psql " + "postgresql://" + "dbuser:MyDbPass99!" + "@localhost:5432/prod",
			wantReason:  "Discovered database credentials in command execution history",
		},
	}
	for _, tc := range positives {
		res := auditHistoryLine(tc.line, "testuser", "/home/test/.zsh_history", 15)
		if res == nil {
			t.Fatalf("expected finding for %q, got nil", tc.line)
		}
		if res.Command != tc.wantCommand {
			t.Errorf("line %q: Command = %q, want %q", tc.line, res.Command, tc.wantCommand)
		}
		if res.Reason != tc.wantReason {
			t.Errorf("line %q: Reason = %q, want %q", tc.line, res.Reason, tc.wantReason)
		}
	}

	negatives := []string{
		": 1700000000:0;mkdir -p /tmp/foo",
		": 1700000000:0;ssh -p 22 user@host",
		": 1700000000:0;docker run -p 8080:80 nginx",
		": 1700000000:0;# comment",
		": 1700000000:0;   # export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
		": 1700000000:0;   ",
		": 1700000000:0;export DB_PASS=$MY_PASS",
	}
	for _, line := range negatives {
		if res := auditHistoryLine(line, "testuser", "/home/test/.zsh_history", 15); res != nil {
			t.Errorf("expected nil for negative zsh line %q, got %+v", line, res)
		}
	}
}

func testHistoryScanHistoryFilesInternal(t *testing.T) {
	origMask := AuditCfg.MaskSecrets
	AuditCfg.MaskSecrets = false
	defer func() { AuditCfg.MaskSecrets = origMask }()

	root := t.TempDir()
	aliceDir := filepath.Join(root, "alice")
	bobDir := filepath.Join(root, "bob")
	if err := os.MkdirAll(aliceDir, 0700); err != nil {
		t.Fatalf("failed to create alice dir: %v", err)
	}
	if err := os.MkdirAll(bobDir, 0700); err != nil {
		t.Fatalf("failed to create bob dir: %v", err)
	}

	aliceZsh := strings.Join([]string{
		": 1700000000:0;# comment with " + "AKIA" + "IOSFODNN7EXAMPLE",
		": 1700000000:0;mkdir -p /tmp/foo",
		": 1700000000:1;mysql -u root -pSecret123",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(aliceDir, ".zsh_history"), []byte(aliceZsh), 0600); err != nil {
		t.Fatalf("failed to write alice .zsh_history: %v", err)
	}

	bobBash := strings.Join([]string{
		"ls -la /tmp",
		"export AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(bobDir, ".bash_history"), []byte(bobBash), 0600); err != nil {
		t.Fatalf("failed to write bob .bash_history: %v", err)
	}

	users := []SystemUserInfo{
		{Username: "alice", HomeDir: aliceDir},
		{Username: "bob", HomeDir: bobDir},
	}
	results, err := scanHistoryFilesInternal(users)
	if err != nil {
		t.Fatalf("scanHistoryFilesInternal returned unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(results), results)
	}

	if results[0].User != "alice" || results[0].LineNumber != 3 || results[0].Command != "mysql -u root -pSecret123" {
		t.Errorf("unexpected first result: %+v", results[0])
	}
	if results[1].User != "bob" || results[1].LineNumber != 2 || results[1].Command != "export AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE" {
		t.Errorf("unexpected second result: %+v", results[1])
	}
}
