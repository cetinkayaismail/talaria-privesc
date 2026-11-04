package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	t.Run("T0.5.1_Positive_ScanSecrets", testSecretsPositiveScanSecrets)
	t.Run("T0.5.1_Positive_SpecializedAnalyzers", testSecretsPositiveSpecializedAnalyzers)
	t.Run("T0.5.1_Positive_ScanRootSecrets", testSecretsPositiveScanRootSecrets)
	t.Run("T0.5.1_Positive_ScanMailSpools", testSecretsPositiveScanMailSpools)
	t.Run("T0.5.2_Negative_BoundaryGuards", testSecretsNegativeBoundaryGuards)
	t.Run("T0.5.3_EmptyAndMissingPath", testSecretsEmptyAndMissingPath)
	t.Run("T0.5.4_MalformedAndBinaryGarbage", testSecretsMalformedAndBinaryGarbage)
	t.Run("T0.5.5_LongLine64KIRegression", testSecretsLongLine64KIRegression)
	t.Run("T0.5.6_PermissionDenied", testSecretsPermissionDenied)
	t.Run("T0.5.7_Symlinks", testSecretsSymlinks)
	t.Run("T0.5.10_ResultLevelJSON", testSecretsResultLevelJSON)
	t.Run("Auxiliary_HelperFunctions", testSecretsAuxiliaryHelpers)
}

// testSecretsPositiveScanSecrets verifies positive secret findings across Tier 1, 2, and 3.
func testSecretsPositiveScanSecrets(t *testing.T) {
	tmpDir := t.TempDir()

	// Tier 1: Critical filename (id_rsa)
	rsaPath := filepath.Join(tmpDir, "id_rsa")
	rsaContent := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"
	if err := os.WriteFile(rsaPath, []byte(rsaContent), 0600); err != nil {
		t.Fatalf("failed to write id_rsa: %v", err)
	}

	// Tier 1: Binary credential store (.kdbx)
	kdbxPath := filepath.Join(tmpDir, "vault.kdbx")
	if err := os.WriteFile(kdbxPath, []byte("fake-kdbx-header-bytes"), 0600); err != nil {
		t.Fatalf("failed to write vault.kdbx: %v", err)
	}

	// Tier 2: Medium filename (.env) + content
	envPath := filepath.Join(tmpDir, ".env")
	envContent := "DB_PASSWORD=\"SuperSecret!98765\"\n"
	if err := os.WriteFile(envPath, []byte(envContent), 0644); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}

	// Tier 3: Generic content match in non-credential filename
	notesPath := filepath.Join(tmpDir, "app_notes.txt")
	notesContent := "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
	if err := os.WriteFile(notesPath, []byte(notesContent), 0644); err != nil {
		t.Fatalf("failed to write app_notes.txt: %v", err)
	}

	// Dual-signal comment credential in configuration file
	confPath := filepath.Join(tmpDir, "deploy.conf")
	confContent := "# mysql credential user:admin & password: \"R9#mK2$pL8@vQ4\"\n"
	if err := os.WriteFile(confPath, []byte(confContent), 0644); err != nil {
		t.Fatalf("failed to write deploy.conf: %v", err)
	}

	fileResults, contentResults := ScanSecrets(tmpDir)

	// Verify Tier 1: id_rsa
	var rsaFile *SensitiveFileResult
	for i := range fileResults {
		if filepath.Base(fileResults[i].Path) == "id_rsa" {
			rsaFile = &fileResults[i]
			break
		}
	}
	if rsaFile == nil {
		t.Fatalf("expected SensitiveFileResult for id_rsa, got none in %v", fileResults)
	}
	if rsaFile.Type != "Critical File (id_rsa)" {
		t.Errorf("id_rsa: expected Type 'Critical File (id_rsa)', got %q", rsaFile.Type)
	}
	if rsaFile.RiskLevel != "CRITICAL" {
		t.Errorf("id_rsa: expected RiskLevel 'CRITICAL', got %q", rsaFile.RiskLevel)
	}

	var rsaContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == "id_rsa" {
			rsaContentRes = &contentResults[i]
			break
		}
	}
	if rsaContentRes == nil {
		t.Fatalf("expected SensitiveContentResult for id_rsa, got none in %v", contentResults)
	}
	if !strings.Contains(rsaContentRes.Snippet, "Preview: -----BEGIN OPENSSH PRIVATE KEY-----") {
		t.Errorf("id_rsa: expected snippet preview, got %q", rsaContentRes.Snippet)
	}

	// Verify Tier 1: vault.kdbx
	var kdbxFile *SensitiveFileResult
	for i := range fileResults {
		if filepath.Base(fileResults[i].Path) == "vault.kdbx" {
			kdbxFile = &fileResults[i]
			break
		}
	}
	if kdbxFile == nil {
		t.Fatalf("expected SensitiveFileResult for vault.kdbx, got none")
	}
	if kdbxFile.Type != "Critical File (.kdbx)" {
		t.Errorf("vault.kdbx: expected Type 'Critical File (.kdbx)', got %q", kdbxFile.Type)
	}
	if kdbxFile.RiskLevel != "CRITICAL" {
		t.Errorf("vault.kdbx: expected RiskLevel 'CRITICAL', got %q", kdbxFile.RiskLevel)
	}

	var kdbxContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == "vault.kdbx" {
			kdbxContentRes = &contentResults[i]
			break
		}
	}
	if kdbxContentRes == nil {
		t.Fatalf("expected SensitiveContentResult for vault.kdbx, got none")
	}
	if !strings.Contains(kdbxContentRes.Snippet, "Binary Credential Store / Keyring Database") {
		t.Errorf("vault.kdbx: expected binary store snippet, got %q", kdbxContentRes.Snippet)
	}

	// Verify Tier 2: .env
	var envFile *SensitiveFileResult
	for i := range fileResults {
		if filepath.Base(fileResults[i].Path) == ".env" {
			envFile = &fileResults[i]
			break
		}
	}
	if envFile == nil {
		t.Fatalf("expected SensitiveFileResult for .env, got none")
	}
	if envFile.Type != "Config File (.env)" {
		t.Errorf(".env: expected Type 'Config File (.env)', got %q", envFile.Type)
	}
	if envFile.RiskLevel != "MEDIUM" {
		t.Errorf(".env: expected RiskLevel 'MEDIUM', got %q", envFile.RiskLevel)
	}

	var envContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == ".env" {
			envContentRes = &contentResults[i]
			break
		}
	}
	if envContentRes == nil {
		t.Fatalf("expected SensitiveContentResult for .env, got none")
	}
	if !strings.Contains(envContentRes.Snippet, "DB_PASSWORD: SuperSecret!98765") {
		t.Errorf(".env: expected DB_PASSWORD snippet, got %q", envContentRes.Snippet)
	}

	// Verify Tier 3: app_notes.txt
	var notesFile *SensitiveFileResult
	for i := range fileResults {
		if filepath.Base(fileResults[i].Path) == "app_notes.txt" {
			notesFile = &fileResults[i]
			break
		}
	}
	if notesFile == nil {
		t.Fatalf("expected SensitiveFileResult for app_notes.txt, got none")
	}
	if notesFile.Type != "Content Match" {
		t.Errorf("app_notes.txt: expected Type 'Content Match', got %q", notesFile.Type)
	}
	if notesFile.RiskLevel != "HIGH" {
		t.Errorf("app_notes.txt: expected RiskLevel 'HIGH', got %q", notesFile.RiskLevel)
	}

	var notesContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == "app_notes.txt" {
			notesContentRes = &contentResults[i]
			break
		}
	}
	if notesContentRes == nil {
		t.Fatalf("expected SensitiveContentResult for app_notes.txt, got none")
	}
	if !strings.Contains(notesContentRes.Snippet, "AWS Access Key ID: AKIAIOSFODNN7EXAMPLE") {
		t.Errorf("app_notes.txt: expected AWS key snippet, got %q", notesContentRes.Snippet)
	}

	// Verify Dual-signal comment: deploy.conf
	var confContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == "deploy.conf" {
			confContentRes = &contentResults[i]
			break
		}
	}
	if confContentRes == nil {
		t.Fatalf("expected SensitiveContentResult for deploy.conf, got none")
	}
	if !strings.HasPrefix(confContentRes.Snippet, "Credential in comment:") {
		t.Errorf("deploy.conf: expected 'Credential in comment:' prefix, got %q", confContentRes.Snippet)
	}
}

// testSecretsPositiveSpecializedAnalyzers verifies each specialized parser in analyzeFileContent.
func testSecretsPositiveSpecializedAnalyzers(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. MySQL config (.my.cnf)
	myCnfPath := filepath.Join(tmpDir, ".my.cnf")
	if err := os.WriteFile(myCnfPath, []byte("[client]\npassword = \"MysqlP@ss99!\"\n"), 0600); err != nil {
		t.Fatalf("failed to write .my.cnf: %v", err)
	}
	snippet := analyzeFileContent(myCnfPath, ".my.cnf")
	if snippet != "MySQL Password: MysqlP@ss99!" {
		t.Errorf("MySQL parser: expected 'MySQL Password: MysqlP@ss99!', got %q", snippet)
	}

	// 2. OpenVPN (.ovpn) with credential file pointer
	credPath := filepath.Join(tmpDir, "vpn_creds.txt")
	if err := os.WriteFile(credPath, []byte("vpnuser\nVpnP@ss123\n"), 0600); err != nil {
		t.Fatalf("failed to write vpn_creds.txt: %v", err)
	}
	ovpnPath := filepath.Join(tmpDir, "client.ovpn")
	if err := os.WriteFile(ovpnPath, []byte("client\nauth-user-pass vpn_creds.txt\n"), 0600); err != nil {
		t.Fatalf("failed to write client.ovpn: %v", err)
	}
	snippet = analyzeFileContent(ovpnPath, "client.ovpn")
	expectedOvpn := "OpenVPN Credentials → User: vpnuser | Password: VpnP@ss123 (from " + credPath + ")"
	if snippet != expectedOvpn {
		t.Errorf("OpenVPN parser: expected %q, got %q", expectedOvpn, snippet)
	}

	// 2b. OpenVPN with inline credentials
	inlineOvpnPath := filepath.Join(tmpDir, "inline.ovpn")
	if err := os.WriteFile(inlineOvpnPath, []byte("client\nauth-user-pass\n"), 0600); err != nil {
		t.Fatalf("failed to write inline.ovpn: %v", err)
	}
	snippet = analyzeFileContent(inlineOvpnPath, "inline.ovpn")
	if !strings.Contains(snippet, "inline credentials") {
		t.Errorf("OpenVPN inline parser: expected inline indicator, got %q", snippet)
	}

	// 3. auth.txt (user on line 1, pass on line 2)
	authPath := filepath.Join(tmpDir, "auth.txt")
	if err := os.WriteFile(authPath, []byte("admin\nAdminSecret99\n"), 0600); err != nil {
		t.Fatalf("failed to write auth.txt: %v", err)
	}
	snippet = analyzeFileContent(authPath, "auth.txt")
	if snippet != "Plaintext Credentials → User: admin | Password: AdminSecret99" {
		t.Errorf("auth.txt parser: expected user+pass snippet, got %q", snippet)
	}

	// 3b. auth.txt with password only
	singleAuthPath := filepath.Join(tmpDir, "single_auth.txt")
	if err := os.WriteFile(singleAuthPath, []byte("SingleSecretKey99\n"), 0600); err != nil {
		t.Fatalf("failed to write single_auth.txt: %v", err)
	}
	snippet = analyzeFileContent(singleAuthPath, "single_auth.txt")
	if snippet != "Plaintext Secret: SingleSecretKey99" {
		t.Errorf("auth.txt single line parser: expected 'Plaintext Secret: SingleSecretKey99', got %q", snippet)
	}

	// 4. Docker config.json (base64 encoded auth)
	dockerDir := filepath.Join(tmpDir, ".docker")
	if err := os.MkdirAll(dockerDir, 0700); err != nil {
		t.Fatalf("failed to create .docker: %v", err)
	}
	dockerCfgPath := filepath.Join(dockerDir, "config.json")
	dockerCfgContent := `{"auths":{"index.docker.io":{"auth":"dXNlcjpwYXNzd29yZDEyMzQ1Njc4"}}}`
	if err := os.WriteFile(dockerCfgPath, []byte(dockerCfgContent), 0600); err != nil {
		t.Fatalf("failed to write docker config.json: %v", err)
	}
	snippet = analyzeFileContent(dockerCfgPath, "config.json")
	if !strings.Contains(snippet, "Docker Registry Auth (base64): dXNlcjpwYXNzd29yZDEyMzQ1Njc4") {
		t.Errorf("docker config parser: expected base64 snippet, got %q", snippet)
	}

	// 5. Git config with embedded URL credentials
	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.MkdirAll(gitDir, 0700); err != nil {
		t.Fatalf("failed to create .git: %v", err)
	}
	gitCfgPath := filepath.Join(gitDir, "config")
	gitCfgContent := "[remote \"origin\"]\n\turl = https://dev:G1tP@ssw0rd99@github.com/org/repo.git\n"
	if err := os.WriteFile(gitCfgPath, []byte(gitCfgContent), 0600); err != nil {
		t.Fatalf("failed to write git config: %v", err)
	}
	snippet = analyzeFileContent(gitCfgPath, "config")
	// Note: regex [^@\s]+ matches up to the first '@', characterizing production behavior on '@' in password
	if snippet != "Git Embedded Credential in URL → Password: G1tP" {
		t.Errorf("git config parser: expected 'Git Embedded Credential in URL → Password: G1tP', got %q", snippet)
	}

	// 6. IRSSI config
	irssiDir := filepath.Join(tmpDir, ".irssi")
	if err := os.MkdirAll(irssiDir, 0700); err != nil {
		t.Fatalf("failed to create .irssi: %v", err)
	}
	irssiCfgPath := filepath.Join(irssiDir, "config")
	irssiCfgContent := "servers = (\n  { address = \"irc.chat.net\"; connect_password = \"IrcSecret!99\"; }\n);\n"
	if err := os.WriteFile(irssiCfgPath, []byte(irssiCfgContent), 0600); err != nil {
		t.Fatalf("failed to write irssi config: %v", err)
	}
	snippet = analyzeFileContent(irssiCfgPath, "config")
	if snippet != "IRSSI Password: IrcSecret!99" {
		t.Errorf("IRSSI parser: expected 'IRSSI Password: IrcSecret!99', got %q", snippet)
	}

	// 7. fstab mount credential inspection
	fstabPath := filepath.Join(tmpDir, "fstab.bak")
	fstabContent := "//10.0.0.1/share /mnt cifs username=admin,password=CifsP@ss99 0 0\n"
	if err := os.WriteFile(fstabPath, []byte(fstabContent), 0600); err != nil {
		t.Fatalf("failed to write fstab.bak: %v", err)
	}
	snippet = analyzeFileContent(fstabPath, "fstab.bak")
	if !strings.HasPrefix(snippet, "fstab Network/Credential Mount:") || !strings.Contains(snippet, "CifsP@ss99") {
		t.Errorf("fstab parser: expected mount credential snippet, got %q", snippet)
	}
}

// testSecretsPositiveScanRootSecrets verifies targeted root secret detection.
func testSecretsPositiveScanRootSecrets(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. .aws/credentials
	awsDir := filepath.Join(tmpDir, ".aws")
	if err := os.MkdirAll(awsDir, 0700); err != nil {
		t.Fatalf("failed to create .aws: %v", err)
	}
	awsCredPath := filepath.Join(awsDir, "credentials")
	awsContent := "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
	if err := os.WriteFile(awsCredPath, []byte(awsContent), 0600); err != nil {
		t.Fatalf("failed to write .aws/credentials: %v", err)
	}

	// 2. root/.ssh/id_ed25519
	rootSshDir := filepath.Join(tmpDir, "root", ".ssh")
	if err := os.MkdirAll(rootSshDir, 0700); err != nil {
		t.Fatalf("failed to create root/.ssh: %v", err)
	}
	ed25519Path := filepath.Join(rootSshDir, "id_ed25519")
	ed25519Content := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"
	if err := os.WriteFile(ed25519Path, []byte(ed25519Content), 0600); err != nil {
		t.Fatalf("failed to write root/.ssh/id_ed25519: %v", err)
	}

	fileResults, contentResults := ScanRootSecrets(tmpDir)

	var awsFound, sshFound bool
	for _, f := range fileResults {
		if strings.HasSuffix(f.Path, filepath.Join(".aws", "credentials")) {
			awsFound = true
			if f.Type != "Root Hidden Secret (credentials)" {
				t.Errorf(".aws/credentials: expected Type 'Root Hidden Secret (credentials)', got %q", f.Type)
			}
			if f.RiskLevel != "CRITICAL" {
				t.Errorf(".aws/credentials: expected RiskLevel 'CRITICAL', got %q", f.RiskLevel)
			}
		}
		if strings.HasSuffix(f.Path, filepath.Join("root", ".ssh", "id_ed25519")) {
			sshFound = true
			if f.Type != "Root Hidden Secret (id_ed25519)" {
				t.Errorf("id_ed25519: expected Type 'Root Hidden Secret (id_ed25519)', got %q", f.Type)
			}
			if f.RiskLevel != "CRITICAL" {
				t.Errorf("id_ed25519: expected RiskLevel 'CRITICAL', got %q", f.RiskLevel)
			}
		}
	}

	if !awsFound {
		t.Errorf("expected .aws/credentials finding in fileResults: %v", fileResults)
	}
	if !sshFound {
		t.Errorf("expected root/.ssh/id_ed25519 finding in fileResults: %v", fileResults)
	}
	if len(contentResults) == 0 {
		t.Errorf("expected non-empty contentResults from ScanRootSecrets")
	}
}

// testSecretsPositiveScanMailSpools tests mail spool detection under /var/mail.
func testSecretsPositiveScanMailSpools(t *testing.T) {
	tmpDir := t.TempDir()
	mailDir := filepath.Join(tmpDir, "var", "mail")
	if err := os.MkdirAll(mailDir, 0755); err != nil {
		t.Fatalf("failed to create var/mail: %v", err)
	}

	// 1. root spool (always CRITICAL even without password)
	rootSpool := filepath.Join(mailDir, "root")
	if err := os.WriteFile(rootSpool, []byte("From: cron@local\nSubject: system backup report\nBackup OK\n"), 0644); err != nil {
		t.Fatalf("failed to write root spool: %v", err)
	}

	// 2. alice spool (contains password keyword -> CRITICAL)
	aliceSpool := filepath.Join(mailDir, "alice")
	aliceContent := "From: helpdesk@local\nYour temporary password is: Reset!9988\n"
	if err := os.WriteFile(aliceSpool, []byte(aliceContent), 0644); err != nil {
		t.Fatalf("failed to write alice spool: %v", err)
	}

	// 3. bob spool (no password -> MEDIUM)
	bobSpool := filepath.Join(mailDir, "bob")
	if err := os.WriteFile(bobSpool, []byte("From: friend@local\nLunch at 12?\n"), 0644); err != nil {
		t.Fatalf("failed to write bob spool: %v", err)
	}

	fileResults, contentResults := ScanMailSpools(tmpDir)

	var rootFile, aliceFile, bobFile *SensitiveFileResult
	for i := range fileResults {
		switch filepath.Base(fileResults[i].Path) {
		case "root":
			rootFile = &fileResults[i]
		case "alice":
			aliceFile = &fileResults[i]
		case "bob":
			bobFile = &fileResults[i]
		}
	}

	if rootFile == nil || rootFile.RiskLevel != "CRITICAL" {
		t.Errorf("root mail spool: expected CRITICAL finding, got %+v", rootFile)
	}
	if aliceFile == nil || aliceFile.RiskLevel != "CRITICAL" {
		t.Errorf("alice mail spool: expected CRITICAL finding, got %+v", aliceFile)
	}
	if bobFile == nil || bobFile.RiskLevel != "MEDIUM" {
		t.Errorf("bob mail spool: expected MEDIUM finding, got %+v", bobFile)
	}

	var aliceContentRes *SensitiveContentResult
	for i := range contentResults {
		if filepath.Base(contentResults[i].Path) == "alice" {
			aliceContentRes = &contentResults[i]
			break
		}
	}
	if aliceContentRes == nil || !strings.Contains(aliceContentRes.Snippet, "Reset!9988") {
		t.Errorf("alice mail content: expected snippet with password line, got %+v", aliceContentRes)
	}
}

// testSecretsNegativeBoundaryGuards verifies FP reduction guards.
func testSecretsNegativeBoundaryGuards(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Public key (.pub) must be ignored
	pubKeyPath := filepath.Join(tmpDir, "id_rsa.pub")
	pubContent := "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC3f... user@host\n"
	if err := os.WriteFile(pubKeyPath, []byte(pubContent), 0644); err != nil {
		t.Fatalf("failed to write id_rsa.pub: %v", err)
	}

	// 2. Single-signal comment line (has password keyword, but lacks user/login indicator)
	singleSignalPath := filepath.Join(tmpDir, "single_signal.conf")
	singleSignalContent := "# password = \"SuperSecret!98765\"\n"
	if err := os.WriteFile(singleSignalPath, []byte(singleSignalContent), 0644); err != nil {
		t.Fatalf("failed to write single_signal.conf: %v", err)
	}

	// 3. Inline comment stripped before regex matching
	inlineCommentPath := filepath.Join(tmpDir, "inline_comment.conf")
	inlineCommentContent := "status = ok # password = \"SuperSecret!98765\"\n"
	if err := os.WriteFile(inlineCommentPath, []byte(inlineCommentContent), 0644); err != nil {
		t.Fatalf("failed to write inline_comment.conf: %v", err)
	}

	// 4. Placeholder and template values
	templatePath := filepath.Join(tmpDir, "template.conf")
	templateContent := `
password = "changeme"
password = "${DB_PASS}"
password = "{{SECRET}}"
password = "<PASSWORD>"
password = "__PLACEHOLDER__"
password = "password"
secret = $my_secret
`
	if err := os.WriteFile(templatePath, []byte(templateContent), 0644); err != nil {
		t.Fatalf("failed to write template.conf: %v", err)
	}

	// 5. Binary ELF file containing secret-like string
	elfPath := filepath.Join(tmpDir, "dummy_bin.bin")
	elfData := append([]byte{0x7F, 'E', 'L', 'F'}, []byte("password = \"SuperSecret!98765\"")...)
	if err := os.WriteFile(elfPath, elfData, 0755); err != nil {
		t.Fatalf("failed to write dummy_bin.bin: %v", err)
	}

	// 6. Binary file extensions (.png, .so)
	pngPath := filepath.Join(tmpDir, "logo.png")
	if err := os.WriteFile(pngPath, []byte("password = \"SuperSecret!98765\""), 0644); err != nil {
		t.Fatalf("failed to write logo.png: %v", err)
	}
	soPath := filepath.Join(tmpDir, "libcustom.so")
	if err := os.WriteFile(soPath, []byte("password = \"SuperSecret!98765\""), 0644); err != nil {
		t.Fatalf("failed to write libcustom.so: %v", err)
	}

	// 7. Oversized file (> 500,000 bytes)
	largePath := filepath.Join(tmpDir, "huge.txt")
	largeData := bytes.Repeat([]byte("a"), 500001)
	if err := os.WriteFile(largePath, largeData, 0644); err != nil {
		t.Fatalf("failed to write huge.txt: %v", err)
	}

	fileResults, contentResults := ScanSecrets(tmpDir)
	if len(fileResults) != 0 {
		t.Errorf("expected 0 file results from negative boundary inputs, got %d: %+v", len(fileResults), fileResults)
	}
	if len(contentResults) != 0 {
		t.Errorf("expected 0 content results from negative boundary inputs, got %d: %+v", len(contentResults), contentResults)
	}
}

// testSecretsEmptyAndMissingPath verifies graceful handling of empty or missing paths.
func testSecretsEmptyAndMissingPath(t *testing.T) {
	emptyDir := t.TempDir()
	missingDir := filepath.Join(emptyDir, "nonexistent_directory_xyz")

	// ScanSecrets on empty dir
	fRes, cRes := ScanSecrets(emptyDir)
	if len(fRes) != 0 || len(cRes) != 0 {
		t.Errorf("ScanSecrets(emptyDir): expected 0 results, got f=%d, c=%d", len(fRes), len(cRes))
	}

	// ScanSecrets on missing dir
	fRes, cRes = ScanSecrets(missingDir)
	if len(fRes) != 0 || len(cRes) != 0 {
		t.Errorf("ScanSecrets(missingDir): expected 0 results, got f=%d, c=%d", len(fRes), len(cRes))
	}

	// ScanRootSecrets on missing dir
	fRes, cRes = ScanRootSecrets(missingDir)
	if len(fRes) != 0 || len(cRes) != 0 {
		t.Errorf("ScanRootSecrets(missingDir): expected 0 results, got f=%d, c=%d", len(fRes), len(cRes))
	}

	// ScanMailSpools on missing dir
	fRes, cRes = ScanMailSpools(missingDir)
	if len(fRes) != 0 || len(cRes) != 0 {
		t.Errorf("ScanMailSpools(missingDir): expected 0 results, got f=%d, c=%d", len(fRes), len(cRes))
	}

	// Empty files should not panic
	emptyFile := filepath.Join(emptyDir, "empty.txt")
	if err := os.WriteFile(emptyFile, nil, 0644); err != nil {
		t.Fatalf("failed to write empty file: %v", err)
	}
	emptyRsa := filepath.Join(emptyDir, "id_rsa")
	if err := os.WriteFile(emptyRsa, nil, 0600); err != nil {
		t.Fatalf("failed to write empty id_rsa: %v", err)
	}

	fRes, cRes = ScanSecrets(emptyDir)
	// empty id_rsa has previewFirstLine == "", so preview is empty and Tier 1 does not add it
	if len(fRes) != 0 || len(cRes) != 0 {
		t.Errorf("ScanSecrets with empty files: expected 0 results, got f=%d, c=%d", len(fRes), len(cRes))
	}
}

// testSecretsMalformedAndBinaryGarbage verifies resilience against null bytes, CRLF, and unclosed quotes.
func testSecretsMalformedAndBinaryGarbage(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Null bytes in file header
	nullBytesPath := filepath.Join(tmpDir, "corrupt.txt")
	if err := os.WriteFile(nullBytesPath, []byte{0x41, 0x00, 0x42, 0x00, 0x43}, 0644); err != nil {
		t.Fatalf("failed to write corrupt.txt: %v", err)
	}

	// 2. CRLF line endings with Google API key
	crlfPath := filepath.Join(tmpDir, "google_keys.env")
	crlfContent := "Google_API_Key=AIzaSyD-sample-key-123456789012345678\r\n"
	if err := os.WriteFile(crlfPath, []byte(crlfContent), 0644); err != nil {
		t.Fatalf("failed to write google_keys.env: %v", err)
	}

	// 3. Unterminated quote
	unclosedQuotePath := filepath.Join(tmpDir, "unclosed.conf")
	unclosedContent := "secret = \"unclosed_string_value_without_closing_quote\n"
	if err := os.WriteFile(unclosedQuotePath, []byte(unclosedContent), 0644); err != nil {
		t.Fatalf("failed to write unclosed.conf: %v", err)
	}

	_, contentResults := ScanSecrets(tmpDir)

	var googleKeyFound bool
	for _, c := range contentResults {
		if strings.Contains(c.Snippet, "AIzaSyD-sample-key-123456789012345678") {
			googleKeyFound = true
		}
	}
	if !googleKeyFound {
		t.Errorf("expected Google API key finding in CRLF file, got %v", contentResults)
	}
}

// testSecretsLongLine64KIRegression verifies regression #113 (bufio.ErrTooLong on >64KB line).
func testSecretsLongLine64KIRegression(t *testing.T) {
	tmpDir := t.TempDir()

	longLinePath := filepath.Join(tmpDir, "giant_config.txt")
	giantComment := "# " + strings.Repeat("A", 75*1024) + "\n"
	secretLine := "API_TOKEN=\"K9#mP2$vL8@qR4!xZ7\"\n"

	f, err := os.Create(longLinePath)
	if err != nil {
		t.Fatalf("failed to create giant_config.txt: %v", err)
	}
	if _, err := f.WriteString(giantComment); err != nil {
		f.Close()
		t.Fatalf("failed to write giant comment: %v", err)
	}
	if _, err := f.WriteString(secretLine); err != nil {
		f.Close()
		t.Fatalf("failed to write secret line: %v", err)
	}
	f.Close()

	_, contentResults := ScanSecrets(tmpDir)

	var foundToken bool
	for _, c := range contentResults {
		if strings.Contains(c.Snippet, "K9#mP2$vL8@qR4!xZ7") {
			foundToken = true
			break
		}
	}
	if !foundToken {
		t.Errorf("expected API_TOKEN finding after >64KB comment line, got %v", contentResults)
	}
}

// testSecretsPermissionDenied verifies that unreadable critical files do not produce false positives (FP-01).
func testSecretsPermissionDenied(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("skipping permission denied test when running as root")
	}

	tmpDir := t.TempDir()
	shadowPath := filepath.Join(tmpDir, "shadow")
	if err := os.WriteFile(shadowPath, []byte("root:$6$encryptedhash:19000:0:99999:7:::\n"), 0600); err != nil {
		t.Fatalf("failed to write shadow: %v", err)
	}

	if err := os.Chmod(shadowPath, 0000); err != nil {
		t.Fatalf("failed to chmod 0000: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(shadowPath, 0644)
	})

	fileResults, contentResults := ScanSecrets(tmpDir)
	for _, f := range fileResults {
		if filepath.Base(f.Path) == "shadow" {
			t.Errorf("unreadable shadow file should NOT produce file finding: %+v", f)
		}
	}
	for _, c := range contentResults {
		if filepath.Base(c.Path) == "shadow" {
			t.Errorf("unreadable shadow file should NOT produce content finding: %+v", c)
		}
	}
}

// testSecretsSymlinks verifies that symlinks are not followed and loops terminate cleanly.
func testSecretsSymlinks(t *testing.T) {
	tmpDir := t.TempDir()

	realSecret := filepath.Join(tmpDir, "real_secret.txt")
	if err := os.WriteFile(realSecret, []byte("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"), 0644); err != nil {
		t.Fatalf("failed to write real_secret.txt: %v", err)
	}

	// Symlink to real secret
	symlinkToSecret := filepath.Join(tmpDir, "link_to_secret.txt")
	if err := os.Symlink(realSecret, symlinkToSecret); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	// Dangling symlink
	danglingLink := filepath.Join(tmpDir, "broken_link.txt")
	_ = os.Symlink(filepath.Join(tmpDir, "missing_target.txt"), danglingLink)

	// Self-referential symlink loop
	loopLink := filepath.Join(tmpDir, "loop_link")
	_ = os.Symlink(loopLink, loopLink)

	fileResults, contentResults := ScanSecrets(tmpDir)

	for _, f := range fileResults {
		if filepath.Base(f.Path) == "link_to_secret.txt" || filepath.Base(f.Path) == "broken_link.txt" || filepath.Base(f.Path) == "loop_link" {
			t.Errorf("symlink should be ignored by ScanSecrets, got file result: %+v", f)
		}
	}
	for _, c := range contentResults {
		if filepath.Base(c.Path) == "link_to_secret.txt" || filepath.Base(c.Path) == "broken_link.txt" || filepath.Base(c.Path) == "loop_link" {
			t.Errorf("symlink should be ignored by ScanSecrets, got content result: %+v", c)
		}
	}
}

// charSecretsGolden captures normalized test output for characterization comparison.
type charSecretsGolden struct {
	FileResults    []SensitiveFileResult    `json:"file_results"`
	ContentResults []SensitiveContentResult `json:"content_results"`
}

// testSecretsResultLevelJSON validates results against scanners/testdata/char_secrets.json.
func testSecretsResultLevelJSON(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. Critical private key
	if err := os.WriteFile(filepath.Join(tmpDir, "id_rsa"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"), 0600); err != nil {
		t.Fatalf("failed to write id_rsa: %v", err)
	}

	// 2. Binary credential store
	if err := os.WriteFile(filepath.Join(tmpDir, "vault.kdbx"), []byte("dummy kdbx store content"), 0600); err != nil {
		t.Fatalf("failed to write vault.kdbx: %v", err)
	}

	// 3. Medium config file (.env)
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("DB_PASSWORD=\"SuperSecret!98765\"\n"), 0644); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}

	// 4. Content match in generic text file
	if err := os.WriteFile(filepath.Join(tmpDir, "app_notes.txt"), []byte("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"), 0644); err != nil {
		t.Fatalf("failed to write app_notes.txt: %v", err)
	}

	// 5. Dual-signal comment in config
	if err := os.WriteFile(filepath.Join(tmpDir, "deploy.conf"), []byte("# mysql credential user:admin & password: \"R9#mK2$pL8@vQ4\"\n"), 0644); err != nil {
		t.Fatalf("failed to write deploy.conf: %v", err)
	}

	// 6. MySQL .my.cnf
	if err := os.WriteFile(filepath.Join(tmpDir, ".my.cnf"), []byte("[client]\npassword = \"MysqlP@ss99!\"\n"), 0600); err != nil {
		t.Fatalf("failed to write .my.cnf: %v", err)
	}

	// 7. OpenVPN and external credentials
	vpnCredPath := filepath.Join(tmpDir, "vpn_creds.txt")
	if err := os.WriteFile(vpnCredPath, []byte("vpnuser\nVpnP@ss123\n"), 0600); err != nil {
		t.Fatalf("failed to write vpn_creds.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "client.ovpn"), []byte("client\nauth-user-pass vpn_creds.txt\n"), 0644); err != nil {
		t.Fatalf("failed to write client.ovpn: %v", err)
	}

	// 8. auth.txt
	if err := os.WriteFile(filepath.Join(tmpDir, "auth.txt"), []byte("admin\nAdminSecret99\n"), 0600); err != nil {
		t.Fatalf("failed to write auth.txt: %v", err)
	}

	// 9. fstab.bak
	if err := os.WriteFile(filepath.Join(tmpDir, "fstab.bak"), []byte("//10.0.0.1/share /mnt cifs username=admin,password=CifsP@ss99 0 0\n"), 0644); err != nil {
		t.Fatalf("failed to write fstab.bak: %v", err)
	}

	// 10. Subdirectory with .git/config
	subGit := filepath.Join(tmpDir, "sub_git", ".git")
	if err := os.MkdirAll(subGit, 0755); err != nil {
		t.Fatalf("failed to create sub_git/.git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subGit, "config"), []byte("[remote \"origin\"]\n\turl = https://dev:G1tP@ssw0rd99@github.com/org/repo.git\n"), 0644); err != nil {
		t.Fatalf("failed to write .git/config: %v", err)
	}

	// 11. Subdirectory with .irssi/config
	subIrssi := filepath.Join(tmpDir, "sub_irssi", ".irssi")
	if err := os.MkdirAll(subIrssi, 0755); err != nil {
		t.Fatalf("failed to create sub_irssi/.irssi: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subIrssi, "config"), []byte("connect_password = \"IrcSecret!99\";\n"), 0644); err != nil {
		t.Fatalf("failed to write .irssi/config: %v", err)
	}

	// 12. Negative files (must NOT produce results)
	_ = os.WriteFile(filepath.Join(tmpDir, "id_rsa.pub"), []byte("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC... user@host\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, "benign.txt"), []byte("status = ok # password = \"SuperSecret!98765\"\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, "template.env"), []byte("password = \"${DB_PASS}\"\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, "binary.bin"), []byte{0x7F, 'E', 'L', 'F', 0x01}, 0644)

	fileResults, contentResults := ScanSecrets(tmpDir)

	// Sort fileResults by Path
	sort.Slice(fileResults, func(i, j int) bool {
		return fileResults[i].Path < fileResults[j].Path
	})
	// Sort contentResults by Path, then Snippet
	sort.Slice(contentResults, func(i, j int) bool {
		if contentResults[i].Path == contentResults[j].Path {
			return contentResults[i].Snippet < contentResults[j].Snippet
		}
		return contentResults[i].Path < contentResults[j].Path
	})

	// Normalize tmpDir to <TEMP>
	for i := range fileResults {
		fileResults[i].Path = strings.ReplaceAll(fileResults[i].Path, tmpDir, "<TEMP>")
		fileResults[i].Remediation = strings.ReplaceAll(fileResults[i].Remediation, tmpDir, "<TEMP>")
	}
	for i := range contentResults {
		contentResults[i].Path = strings.ReplaceAll(contentResults[i].Path, tmpDir, "<TEMP>")
		contentResults[i].Remediation = strings.ReplaceAll(contentResults[i].Remediation, tmpDir, "<TEMP>")
		contentResults[i].Snippet = strings.ReplaceAll(contentResults[i].Snippet, tmpDir, "<TEMP>")
	}

	golden := charSecretsGolden{
		FileResults:    fileResults,
		ContentResults: contentResults,
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(golden); err != nil {
		t.Fatalf("failed to encode results: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_secrets.json")
	wantBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("failed to read golden file %s: %v", goldenPath, err)
	}

	gotStr := strings.TrimSpace(buf.String())
	wantStr := strings.TrimSpace(string(wantBytes))
	if gotStr != wantStr {
		t.Fatalf("result golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", goldenPath, gotStr, wantStr)
	}
}

// testSecretsAuxiliaryHelpers tests individual helper functions in secrets.go.
func testSecretsAuxiliaryHelpers(t *testing.T) {
	// 1. isFalsePositive
	if !isFalsePositive("changeme") {
		t.Errorf("isFalsePositive('changeme') should be true")
	}
	if !isFalsePositive("password") {
		t.Errorf("isFalsePositive('password') should be true")
	}
	if !isFalsePositive("$bash_var") {
		t.Errorf("isFalsePositive('$bash_var') should be true")
	}
	if !isFalsePositive("minlen=8") {
		t.Errorf("isFalsePositive('minlen=8') should be true")
	}
	if isFalsePositive("SuperSecret!98765") {
		t.Errorf("isFalsePositive('SuperSecret!98765') should be false")
	}

	// 2. calculateEntropy
	lowEntropy := calculateEntropy("aaaaaa")
	highEntropy := calculateEntropy("A1#b9$Zk!")
	if lowEntropy >= highEntropy {
		t.Errorf("expected high entropy > low entropy, got low=%f, high=%f", lowEntropy, highEntropy)
	}

	// 3. isBinary
	if !isBinary("test.png") {
		t.Errorf("isBinary('test.png') should be true")
	}
	if !isBinary("module.so") {
		t.Errorf("isBinary('module.so') should be true")
	}
	if isBinary("config.yaml") {
		t.Errorf("isBinary('config.yaml') should be false")
	}

	// 4. matchCriticalPattern
	if crit, pat := matchCriticalPattern("id_rsa", "/home/user/.ssh/id_rsa"); !crit || pat != "id_rsa" {
		t.Errorf("matchCriticalPattern id_rsa failed: crit=%v, pat=%q", crit, pat)
	}
	if crit, _ := matchCriticalPattern("id_rsa.pub", "/home/user/.ssh/id_rsa.pub"); crit {
		t.Errorf("matchCriticalPattern id_rsa.pub should be false")
	}
	if crit, pat := matchCriticalPattern("credentials", "/home/user/.aws/credentials"); !crit || pat != "credentials" {
		t.Errorf("matchCriticalPattern .aws/credentials failed: crit=%v, pat=%q", crit, pat)
	}

	// 5. matchMediumPattern
	if med, pat := matchMediumPattern(".env"); !med || pat != ".env" {
		t.Errorf("matchMediumPattern .env failed: med=%v, pat=%q", med, pat)
	}
	if med, pat := matchMediumPattern("vpn.ovpn"); !med || pat != ".ovpn" {
		t.Errorf("matchMediumPattern vpn.ovpn failed: med=%v, pat=%q", med, pat)
	}
	if med, _ := matchMediumPattern("regular.txt"); med {
		t.Errorf("matchMediumPattern regular.txt should be false")
	}

	// 6. extractKeyName
	if k := extractKeyName("API_SECRET=\"12345\""); k != "API_SECRET" {
		t.Errorf("extractKeyName: expected API_SECRET, got %q", k)
	}
	if k := extractKeyName("no assignment here"); k != "Secret" {
		t.Errorf("extractKeyName fallback: expected Secret, got %q", k)
	}
}
