package scanners

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestSecrets(t *testing.T) {
	t.Run("T0.5.1_Positive_ScanSecrets", testSecretsPositiveScanSecrets)
	t.Run("T0.5.1_Positive_CloudWireGuardSQL", testSecretsPositiveCloudWireGuardSQL)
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
	t.Run("T3_DecomposedHelpers", testSecretsDecomposedHelpers)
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
	notesContent := "AWS_ACCESS_KEY_ID=" + "AKIA" + "IOSFODNN7EXAMPLE\n"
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
	if !strings.Contains(notesContentRes.Snippet, "AWS Access Key ID: "+"AKIA"+"IOSFODNN7EXAMPLE") {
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

// testSecretsPositiveCloudWireGuardSQL verifies positive detection for SQL dump URIs, WireGuard keys, GCP ADC/PKCS#8, and AWS config secrets.
func testSecretsPositiveCloudWireGuardSQL(t *testing.T) {
	tmpDir := t.TempDir()

	// 1. SQL backup with DB connection URI in SQL comment
	sqlDump := filepath.Join(tmpDir, "db_dump.sql.bak")
	if err := os.WriteFile(sqlDump, []byte("-- MariaDB dump\n-- connection: mysql://root:Sup3rS3cr3t!2026@10.0.0.12/prod\nSELECT 1;\n"), 0644); err != nil {
		t.Fatalf("failed to write db_dump.sql.bak: %v", err)
	}

	// 2. WireGuard config with PrivateKey
	wgDir := filepath.Join(tmpDir, "etc", "wireguard")
	if err := os.MkdirAll(wgDir, 0755); err != nil {
		t.Fatalf("failed to mkdir wireguard: %v", err)
	}
	wgConf := filepath.Join(wgDir, "wg0.conf")
	if err := os.WriteFile(wgConf, []byte("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"), 0644); err != nil {
		t.Fatalf("failed to write wg0.conf: %v", err)
	}

	// 3. GCP application_default_credentials.json (Tier 1 CRITICAL)
	gcloudDir := filepath.Join(tmpDir, ".config", "gcloud")
	if err := os.MkdirAll(gcloudDir, 0755); err != nil {
		t.Fatalf("failed to mkdir gcloud: %v", err)
	}
	adcPath := filepath.Join(gcloudDir, "application_default_credentials.json")
	if err := os.WriteFile(adcPath, []byte(`{"client_id":"123","client_secret":"GOCSPX-abc","type":"authorized_user"}`), 0600); err != nil {
		t.Fatalf("failed to write application_default_credentials.json: %v", err)
	}

	// 4. GCP service account JSON with PKCS#8 private key header (Tier 3 HIGH)
	gcpSA := filepath.Join(tmpDir, "gcp_sa.json")
	if err := os.WriteFile(gcpSA, []byte("{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B\"\n}\n"), 0644); err != nil {
		t.Fatalf("failed to write gcp_sa.json: %v", err)
	}

	// 5. .aws/config containing actual aws_secret_access_key (Tier 3 HIGH)
	awsDir := filepath.Join(tmpDir, ".aws")
	if err := os.MkdirAll(awsDir, 0755); err != nil {
		t.Fatalf("failed to mkdir .aws: %v", err)
	}
	awsCfg := filepath.Join(awsDir, "config")
	if err := os.WriteFile(awsCfg, []byte("[profile prod]\naws_secret_access_key = "+"wJalrXUtnFEMI/"+"K7MDENG/bPxRfiCYEXAMPLEKEY\n"), 0644); err != nil {
		t.Fatalf("failed to write .aws/config: %v", err)
	}

	fileResults, contentResults := ScanSecrets(tmpDir)
	foundFiles := make(map[string]SensitiveFileResult)
	for _, f := range fileResults {
		foundFiles[filepath.Base(f.Path)] = f
	}
	foundContents := make(map[string]SensitiveContentResult)
	for _, c := range contentResults {
		foundContents[filepath.Base(c.Path)] = c
	}

	if f, ok := foundFiles["db_dump.sql.bak"]; !ok || f.RiskLevel != "HIGH" {
		t.Errorf("db_dump.sql.bak: expected HIGH file finding, got %+v (ok=%v)", f, ok)
	}
	if c, ok := foundContents["db_dump.sql.bak"]; !ok || !strings.Contains(c.Snippet, "Sup3rS3cr3t!2026") {
		t.Errorf("db_dump.sql.bak: expected DB URI password snippet, got %+v (ok=%v)", c, ok)
	}
	if f, ok := foundFiles["wg0.conf"]; !ok || f.RiskLevel != "HIGH" {
		t.Errorf("wg0.conf: expected HIGH file finding, got %+v (ok=%v)", f, ok)
	}
	if c, ok := foundContents["wg0.conf"]; !ok || !strings.Contains(c.Snippet, "PrivateKey:") {
		t.Errorf("wg0.conf: expected PrivateKey snippet, got %+v (ok=%v)", c, ok)
	}
	if f, ok := foundFiles["application_default_credentials.json"]; !ok || f.RiskLevel != "CRITICAL" {
		t.Errorf("application_default_credentials.json: expected CRITICAL finding, got %+v (ok=%v)", f, ok)
	}
	if f, ok := foundFiles["gcp_sa.json"]; !ok || f.RiskLevel != "HIGH" {
		t.Errorf("gcp_sa.json: expected HIGH finding, got %+v (ok=%v)", f, ok)
	}
	if f, ok := foundFiles["config"]; !ok || f.RiskLevel != "HIGH" {
		t.Errorf(".aws/config with secret: expected HIGH finding, got %+v (ok=%v)", f, ok)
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
	awsContent := "[default]\naws_access_key_id = " + "AKIA" + "IOSFODNN7EXAMPLE\naws_secret_access_key = " + "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY\n"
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

	// 8. Non-key documentation files mentioning id_rsa and non-PEM backup filenames
	idRsaDoc := filepath.Join(tmpDir, "id_rsa.txt")
	if err := os.WriteFile(idRsaDoc, []byte("Instructions: generate your SSH key with ssh-keygen -t rsa -f ~/.ssh/id_rsa\n"), 0644); err != nil {
		t.Fatalf("failed to write id_rsa.txt: %v", err)
	}
	idRsaNonPem := filepath.Join(tmpDir, "id_rsa.backup")
	if err := os.WriteFile(idRsaNonPem, []byte("backup note: rotate old keys quarterly\n"), 0644); err != nil {
		t.Fatalf("failed to write id_rsa.backup: %v", err)
	}

	// 9. Shell history files (handled by ScanHistoryFiles, not filename-only CRITICAL in ScanSecrets)
	for _, hName := range []string{".bash_history", ".zsh_history", ".sh_history", ".history"} {
		if err := os.WriteFile(filepath.Join(tmpDir, hName), []byte("ls -la\ncd /var/www\ngit status\n"), 0600); err != nil {
			t.Fatalf("failed to write %s: %v", hName, err)
		}
	}

	// 10. Benign ~/.aws/config without credentials
	awsDir := filepath.Join(tmpDir, ".aws")
	if err := os.MkdirAll(awsDir, 0700); err != nil {
		t.Fatalf("failed to create .aws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(awsDir, "config"), []byte("[default]\nregion = us-east-1\noutput = json\n"), 0644); err != nil {
		t.Fatalf("failed to write .aws/config: %v", err)
	}

	// 11. .env template/example files with placeholder values
	for _, envTmpl := range []string{".env.example", ".env.sample", ".env.template", ".env.dist"} {
		if err := os.WriteFile(filepath.Join(tmpDir, envTmpl), []byte("DB_PASSWORD=\"${DB_PASS}\"\nAPI_KEY=changeme\n"), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", envTmpl, err)
		}
	}

	// 12. WireGuard benign fields (PublicKey, path value, boolean) and placeholder DB URI
	wgBenign := filepath.Join(tmpDir, "wg_benign.conf")
	wgBenignContent := "[Interface]\nPrivateKey = /etc/wireguard/private.key\nPresharedKey = false\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
	if err := os.WriteFile(wgBenign, []byte(wgBenignContent), 0644); err != nil {
		t.Fatalf("failed to write wg_benign.conf: %v", err)
	}
	sqlBenign := filepath.Join(tmpDir, "schema.sql.bak")
	if err := os.WriteFile(sqlBenign, []byte("-- connection: mysql://root:changeme@127.0.0.1/app\n-- connection: postgres://app:${PG_PASS}@db/app\n"), 0644); err != nil {
		t.Fatalf("failed to write schema.sql.bak: %v", err)
	}

	fileResults, contentResults := ScanSecrets(tmpDir)
	if len(fileResults) != 0 {
		t.Errorf("expected 0 file results from negative boundary inputs, got %d: %+v", len(fileResults), fileResults)
	}
	if len(contentResults) != 0 {
		t.Errorf("expected 0 content results from negative boundary inputs, got %d: %+v", len(contentResults), contentResults)
	}

	// 13. Current non-root user's own ~/.ssh/id_ed25519 must be skipped (neg-ssh-own)
	if os.Getuid() != 0 {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		ownSSH := filepath.Join(fakeHome, ".ssh")
		if err := os.MkdirAll(ownSSH, 0700); err != nil {
			t.Fatalf("failed to create fake ~/.ssh: %v", err)
		}
		ownKey := filepath.Join(ownSSH, "id_ed25519")
		if err := os.WriteFile(ownKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"), 0600); err != nil {
			t.Fatalf("failed to write own id_ed25519: %v", err)
		}
		ownFiles, ownContents := ScanSecrets(fakeHome)
		if len(ownFiles) != 0 || len(ownContents) != 0 {
			t.Errorf("expected 0 findings for own ~/.ssh key, got files=%+v contents=%+v", ownFiles, ownContents)
		}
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
	crlfContent := "Google_API_Key=" + "AIza" + "SyD-sample-key-123456789012345678\r\n"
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
		if strings.Contains(c.Snippet, "AIza"+"SyD-sample-key-123456789012345678") {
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
	if err := os.WriteFile(realSecret, []byte("AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE\n"), 0644); err != nil {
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
	if err := os.WriteFile(filepath.Join(tmpDir, "app_notes.txt"), []byte("AWS_ACCESS_KEY_ID="+"AKIA"+"IOSFODNN7EXAMPLE\n"), 0644); err != nil {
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
	for _, docName := range []string{"id_rsa.txt", "id_rsa.md", "id_rsa.rst", "id_rsa.doc", "id_rsa.pdf", "id_rsa.bak", "id_rsa.log", "id_rsa.json", "id_rsa.yaml", "id_rsa.yml"} {
		if crit, _ := matchCriticalPattern(docName, "/tmp/"+docName); crit {
			t.Errorf("matchCriticalPattern %s should be false", docName)
		}
	}
	for _, histName := range []string{".bash_history", ".zsh_history", ".sh_history", ".history"} {
		if crit, _ := matchCriticalPattern(histName, "/home/user/"+histName); crit {
			t.Errorf("matchCriticalPattern %s should be false", histName)
		}
	}
	if crit, _ := matchCriticalPattern("config", "/home/user/.aws/config"); crit {
		t.Errorf("matchCriticalPattern .aws/config should be false")
	}
	if crit, pat := matchCriticalPattern("credentials", "/home/user/.aws/credentials"); !crit || pat != "credentials" {
		t.Errorf("matchCriticalPattern .aws/credentials failed: crit=%v, pat=%q", crit, pat)
	}
	if crit, pat := matchCriticalPattern("application_default_credentials.json", "/home/user/.config/gcloud/application_default_credentials.json"); !crit || pat != "application_default_credentials.json" {
		t.Errorf("matchCriticalPattern application_default_credentials.json failed: crit=%v, pat=%q", crit, pat)
	}

	// 5. matchMediumPattern
	if med, pat := matchMediumPattern(".env"); !med || pat != ".env" {
		t.Errorf("matchMediumPattern .env failed: med=%v, pat=%q", med, pat)
	}
	if med, pat := matchMediumPattern(".env.production"); !med || pat != ".env.*" {
		t.Errorf("matchMediumPattern .env.production failed: med=%v, pat=%q", med, pat)
	}
	for _, tmpl := range []string{".env.example", ".env.sample", ".env.template", ".env.dist"} {
		if med, _ := matchMediumPattern(tmpl); med {
			t.Errorf("matchMediumPattern %s should be false", tmpl)
		}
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

// testSecretsDecomposedHelpers covers T3.0.1-T3.0.4 and T3.1.B2 unit cases for extracted secrets helpers.
func testSecretsDecomposedHelpers(t *testing.T) {
	t.Run("scanGenericContent", testSecretsScanGenericContent)
	t.Run("resolveRootSecretDirs", testSecretsResolveRootSecretDirs)
	t.Run("resolveMailSpoolDirs", testSecretsResolveMailSpoolDirs)
	t.Run("buildMailSpoolFinding", testSecretsBuildMailSpoolFinding)
	t.Run("auditRootSecretDir_CriticalPlusContent", testSecretsAuditRootSecretDirCriticalPlusContent)
	t.Run("auditMailSpoolDir_BoundaryAndPermissions", testSecretsAuditMailSpoolDirBoundary)
}

func testSecretsScanGenericContent(t *testing.T) {
	if got := genericContentScan(nil, "/tmp/app.conf"); got != "" {
		t.Errorf("genericContentScan(nil) = %q, want empty", got)
	}

	// Medium-entropy value "abcdefgh" has Shannon entropy log2(8) = 3.0 (between 2.8 and 3.5).
	longLineWithSecret := strings.Repeat(" ", 70*1024) + "AWS_KEY=" + "AKIA" + "IOSFODNN7EXAMPLE"
	longCommentBeforeSecret := "# " + strings.Repeat("A", 70*1024) + "\nAPI_TOKEN=\"K9#mP2$vL8@qR4!xZ7\"\n"
	over500Lines := strings.Repeat("ok = 1\n", 500) + "DB_PASS=\"SuperSecret!98765\"\n"

	cases := []struct {
		name string
		r    io.Reader
		path string
		want string
	}{
		{name: "nil reader", r: nil, path: "/tmp/app.conf", want: ""},
		{name: "empty", r: strings.NewReader(""), path: "/tmp/app.conf", want: ""},
		{name: "blank and whitespace", r: strings.NewReader("\n   \r\n\t\n"), path: "/tmp/app.conf", want: ""},
		{
			name: "comment-only single signal hash",
			r:    strings.NewReader("# password = \"SuperSecret!98765\"\n"),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "comment-only single signal slash and semicolon",
			r:    strings.NewReader("// secret = \"SuperSecret!98765\"\n; user: admin\n"),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "comment-only dual signal user and pass",
			r:    strings.NewReader("# user: admin password: \"R9#mK2$pL8@vQ4\"\n"),
			path: "/tmp/app.conf",
			want: "Credential in comment: user: admin password: \"R9#mK2$pL8@vQ4\"",
		},
		{
			name: "comment-only dual signal slash login pwd",
			r:    strings.NewReader("// login: deploy pwd: \"R9#mK2$pL8@vQ4\"\n"),
			path: "/tmp/app.conf",
			want: "Credential in comment: login: deploy pwd: \"R9#mK2$pL8@vQ4\"",
		},
		{
			name: "CRLF line ending",
			r:    strings.NewReader("DB_PASSWORD=\"SuperSecret!98765\"\r\n"),
			path: "/tmp/app.conf",
			want: "DB_PASSWORD: SuperSecret!98765",
		},
		{
			name: "tabs around key and value",
			r:    strings.NewReader("\tAPI_TOKEN\t=\t\"K9#mP2$vL8@qR4!xZ7\"\t\n"),
			path: "/tmp/app.conf",
			want: "API_TOKEN: K9#mP2$vL8@qR4!xZ7",
		},
		{
			name: "line over 64KiB containing secret",
			r:    strings.NewReader(longLineWithSecret),
			path: "/tmp/app.conf",
			want: "AWS Access Key ID: " + "AKIA" + "IOSFODNN7EXAMPLE",
		},
		{
			name: "secret after >64KiB comment line",
			r:    strings.NewReader(longCommentBeforeSecret),
			path: "/tmp/app.conf",
			want: "API_TOKEN: K9#mP2$vL8@qR4!xZ7",
		},
		{
			name: "non-UTF8 and NUL bytes",
			r:    bytes.NewReader([]byte{0xff, 0xfe, 0x00, '\n', 'T', 'O', 'K', 'E', 'N', '=', '"', 'K', '9', '#', 'm', 'P', '2', '$', 'v', 'L', '8', '@', 'q', 'R', '4', '"', '\n'}),
			path: "/tmp/app.conf",
			want: "TOKEN: K9#mP2$vL8@qR4",
		},
		{
			name: "unquoted inline hash comment stripped",
			r:    strings.NewReader("mode = prod # password=\"SuperSecret!98765\"\n"),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "unquoted inline double-slash comment stripped",
			r:    strings.NewReader("mode = prod // password=\"SuperSecret!98765\"\n"),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "unquoted inline semicolon comment stripped",
			r:    strings.NewReader("mode = prod ; secret=\"SuperSecret!98765\"\n"),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "quoted hash inside value preserved",
			r:    strings.NewReader("DB_PASS=\"Super#Secret!98765\"\n"),
			path: "/tmp/app.conf",
			want: "DB_PASS: Super#Secret!98765",
		},
		{
			name: "quoted double-slash inside value preserved",
			r:    strings.NewReader("API_KEY=\"Abc//Def!98765\"\n"),
			path: "/tmp/app.conf",
			want: "API_KEY: Abc//Def!98765",
		},
		{
			name: "quoted semicolon inside value preserved",
			r:    strings.NewReader("TOKEN='Xyz;123!AbCdEf'\n"),
			path: "/tmp/app.conf",
			want: "TOKEN: Xyz;123!AbCdEf",
		},
		{
			name: "template placeholders skipped",
			r: strings.NewReader(strings.Join([]string{
				`password="${VAR}"`,
				`password="{{SECRET}}"`,
				`password="<PASS>"`,
				`password="__TOKEN__"`,
				`password="$(get_secret)"`,
				`password="password"`,
			}, "\n")),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "false-positive documentation strings skipped",
			r:    strings.NewReader("password=placeholder\npassword = enter your password  in the field\n"),
			path: "/tmp/README.md",
			want: "",
		},
		{
			name: "entropy 3.0 flagged in regular config (>2.8)",
			r:    strings.NewReader("password=abcdefgh\n"),
			path: "/etc/app.conf",
			want: "password: abcdefgh",
		},
		{
			name: "entropy 3.0 skipped unquoted in example path (<=3.5)",
			r:    strings.NewReader("password=abcdefgh\n"),
			path: "/etc/example.conf",
			want: "",
		},
		{
			name: "entropy 3.0 skipped unquoted in sample path (<=3.5)",
			r:    strings.NewReader("password=abcdefgh\n"),
			path: "/etc/sample.conf",
			want: "",
		},
		{
			name: "entropy 3.0 skipped unquoted in script (.sh) (<=3.5)",
			r:    strings.NewReader("password=abcdefgh\n"),
			path: "/usr/local/bin/run.sh",
			want: "",
		},
		{
			name: "entropy 3.0 flagged when quoted even in script (.sh)",
			r:    strings.NewReader("password=\"abcdefgh\"\n"),
			path: "/usr/local/bin/run.sh",
			want: "password: abcdefgh",
		},
		{
			name: "entropy >3.5 flagged unquoted in script (.py)",
			r:    strings.NewReader("password=A1@b9$Zk!Qx7M\n"),
			path: "/usr/local/bin/run.py",
			want: "password: A1@b9$Zk!Qx7M",
		},
		{
			name: "netrc password only matched on netrc filenames",
			r:    strings.NewReader("machine db login admin password SuperSecretNetrc99\n"),
			path: "/home/user/.netrc",
			want: "Netrc Password: SuperSecretNetrc99",
		},
		{
			name: "line cap stops after 500 lines",
			r:    strings.NewReader(over500Lines),
			path: "/tmp/app.conf",
			want: "",
		},
		{
			name: "SQL comment DB connection URI detected",
			r:    strings.NewReader("-- MySQL dump\n-- connection: mysql://root:Sup3rS3cr3t!2026@10.0.0.12/prod\n"),
			path: "/var/backups/db_dump.sql.bak",
			want: "Database URI Credential → Password: Sup3rS3cr3t!2026",
		},
		{
			name: "hash comment DB connection URI detected",
			r:    strings.NewReader("# " + "postgresql://" + "appuser:PgS3cr3t!2026" + "@db.internal:5432/prod\n"),
			path: "/tmp/notes.txt",
			want: "Database URI Credential → Password: PgS3cr3t!2026",
		},
		{
			name: "WireGuard PrivateKey detected",
			r:    strings.NewReader("[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"),
			path: "/etc/wireguard/wg0.conf",
			want: "PrivateKey: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
		},
		{
			name: "WireGuard PresharedKey detected",
			r:    strings.NewReader("[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nPresharedKey = FpCyhws9cxwR7mK2L9vQ4zX8nB3jT6pW1dF5gH0kM2E=\n"),
			path: "/etc/wireguard/wg0.conf",
			want: "PresharedKey: FpCyhws9cxwR7mK2L9vQ4zX8nB3jT6pW1dF5gH0kM2E=",
		},
		{
			name: "GCP PKCS8 private key header detected",
			r:    strings.NewReader("{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B\"\n}\n"),
			path: "/opt/gcp/sa.json",
			want: "Private Key Header detected",
		},
		{
			name: "AWS secret access key in .aws/config detected",
			r:    strings.NewReader("[profile prod]\naws_secret_access_key = " + "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY\n"),
			path: "/home/other/.aws/config",
			want: "aws_secret_access_key: " + "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scanGenericContent(tc.r, tc.path)
			if got != tc.want {
				t.Errorf("scanGenericContent(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

func testSecretsResolveRootSecretDirs(t *testing.T) {
	defaultDirs := []string{
		"/.ssh", "/.aws", "/.kube", "/.docker",
		"/.backup", "/.backups", "/.config", "/.secret", "/.secrets",
		"/root/.ssh", "/root/.aws", "/root/.kube", "/root/.docker",
		"/root/.local", "/root/.config",
	}
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{name: "no args defaults to root", args: nil, want: defaultDirs},
		{name: "empty root defaults to root", args: []string{""}, want: defaultDirs},
		{name: "slash root", args: []string{"/"}, want: defaultDirs},
		{
			name: "scoped custom root",
			args: []string{"/mnt/target"},
			want: []string{
				"/mnt/target/.ssh", "/mnt/target/.aws", "/mnt/target/.kube", "/mnt/target/.docker",
				"/mnt/target/.backup", "/mnt/target/.backups", "/mnt/target/.config", "/mnt/target/.secret", "/mnt/target/.secrets",
				"/mnt/target/root/.ssh", "/mnt/target/root/.aws", "/mnt/target/root/.kube", "/mnt/target/root/.docker",
				"/mnt/target/root/.local", "/mnt/target/root/.config",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveRootSecretDirs(tc.args...)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("resolveRootSecretDirs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func testSecretsResolveMailSpoolDirs(t *testing.T) {
	defaultDirs := []string{"/var/mail", "/var/spool/mail"}
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{name: "no args defaults to root", args: nil, want: defaultDirs},
		{name: "empty root defaults to root", args: []string{""}, want: defaultDirs},
		{name: "slash root", args: []string{"/"}, want: defaultDirs},
		{
			name: "scoped custom root",
			args: []string{"/tmp/fs"},
			want: []string{"/tmp/fs/var/mail", "/tmp/fs/var/spool/mail", "/tmp/fs/mail"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveMailSpoolDirs(tc.args...)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("resolveMailSpoolDirs(%v) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func testSecretsBuildMailSpoolFinding(t *testing.T) {
	cases := []struct {
		name         string
		path         string
		user         string
		foundSnippet string
		hasPass      bool
		wantRisk     string
		wantType     string
		wantSnippet  string
	}{
		{
			name:         "regular user without password",
			path:         "/var/mail/bob",
			user:         "bob",
			foundSnippet: "",
			hasPass:      false,
			wantRisk:     "MEDIUM",
			wantType:     "Mailbox Spool (bob)",
			wantSnippet:  "Readable mailbox spool owned by bob",
		},
		{
			name:         "root spool without password",
			path:         "/var/mail/root",
			user:         "root",
			foundSnippet: "",
			hasPass:      false,
			wantRisk:     "CRITICAL",
			wantType:     "Mailbox Spool (root)",
			wantSnippet:  "Readable mailbox spool owned by root",
		},
		{
			name:         "regular user with password snippet",
			path:         "/var/mail/alice",
			user:         "alice",
			foundSnippet: "Your temporary password is: Reset!9988",
			hasPass:      true,
			wantRisk:     "CRITICAL",
			wantType:     "Mailbox Spool (alice)",
			wantSnippet:  "Preview: Your temporary password is: Reset!9988",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fRes, cRes := buildMailSpoolFinding(tc.path, tc.user, tc.foundSnippet, tc.hasPass)
			if fRes.Path != tc.path || fRes.RiskLevel != tc.wantRisk || fRes.Type != tc.wantType {
				t.Errorf("file finding mismatch: got %+v", fRes)
			}
			if fRes.Remediation != "chmod 0600 "+tc.path || fRes.ComplianceTag != "CIS-Linux-5.4.3 / NIST-IA-5(1)" {
				t.Errorf("file metadata mismatch: got %+v", fRes)
			}
			if cRes.Path != tc.path || cRes.Snippet != tc.wantSnippet || cRes.Remediation != "chmod 0600 "+tc.path {
				t.Errorf("content finding mismatch: got %+v", cRes)
			}
		})
	}
}

func testSecretsAuditRootSecretDirCriticalPlusContent(t *testing.T) {
	tmpDir := t.TempDir()
	awsDir := filepath.Join(tmpDir, ".aws")
	if err := os.MkdirAll(awsDir, 0700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	credPath := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credPath, []byte("aws_access_key_id="+"AKIA"+"IOSFODNN7EXAMPLE\n"), 0600); err != nil {
		t.Fatalf("write credentials: %v", err)
	}

	fRes, cRes := auditRootSecretDir(awsDir)
	// Critical file must yield 1 CRITICAL file finding (not duplicated by Root Hidden Content Match)
	// and 2 content findings (Preview + analyzeFileContent match).
	if len(fRes) != 1 || fRes[0].RiskLevel != "CRITICAL" {
		t.Errorf("expected 1 CRITICAL file finding, got %+v", fRes)
	}
	if len(cRes) != 2 {
		t.Errorf("expected 2 content findings (preview + content match), got %+v", cRes)
	}
}

func testSecretsAuditMailSpoolDirBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	// Empty spool should be ignored
	if err := os.WriteFile(filepath.Join(tmpDir, "empty"), nil, 0644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	// Subdirectory should be ignored
	if err := os.Mkdir(filepath.Join(tmpDir, "subdir"), 0755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	// Password past 100-line cap should yield MEDIUM (not CRITICAL)
	past100 := strings.Repeat("From: news@local\n", 100) + "password=ShouldNotBeRead\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "carol"), []byte(past100), 0644); err != nil {
		t.Fatalf("write carol: %v", err)
	}

	fRes, cRes := auditMailSpoolDir(tmpDir)
	if len(fRes) != 1 || fRes[0].RiskLevel != "MEDIUM" {
		t.Errorf("expected 1 MEDIUM finding for carol, got %+v", fRes)
	}
	if len(cRes) != 1 || cRes[0].Snippet != "Readable mailbox spool owned by carol" {
		t.Errorf("expected generic spool snippet for carol, got %+v", cRes)
	}

	if os.Getuid() != 0 {
		locked := filepath.Join(tmpDir, "locked")
		if err := os.WriteFile(locked, []byte("secret=123456\n"), 0600); err != nil {
			t.Fatalf("write locked: %v", err)
		}
		if err := os.Chmod(locked, 0000); err != nil {
			t.Fatalf("chmod locked: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0600) })

		if snippet, readable := readMailSpoolSnippet(locked); readable || snippet != "" {
			t.Errorf("unreadable mail spool: got (%q, %v), want (\"\", false)", snippet, readable)
		}
	}
}
