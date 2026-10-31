package core

import (
	"testing"

	"talaria/models"
)

// TestT2_2_2_And_T2_2_3_AuthSSHAndSessionChains tests SSH, session hijack, and PAM chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_AuthSSHAndSessionChains(t *testing.T) {
	// WritableSSHKeysChain
	sshKeyChain := &WritableSSHKeysChain{}
	posKey := &models.ScanReport{
		SSHKeys:            []models.SSHKeyResult{{Path: "/root/.ssh/authorized_keys", Type: "authorized_keys", TargetUser: "root", IsDangerous: true}},
		NetworkConnections: []models.NetworkConnectionResult{{LocalPort: 22, State: "LISTEN"}},
	}
	if res := sshKeyChain.Evaluate(posKey); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 WritableSSHKeys: expected 1 confirmed finding, got %+v", res)
	}
	negKey := &models.ScanReport{
		SSHKeys:            []models.SSHKeyResult{{Path: "/root/.ssh/authorized_keys", Type: "authorized_keys", TargetUser: "root", IsDangerous: true}},
		NetworkConnections: []models.NetworkConnectionResult{{LocalPort: 80, State: "LISTEN"}},
	}
	if res := sshKeyChain.Evaluate(negKey); len(res) != 0 {
		t.Errorf("T2.2.3 WritableSSHKeys: expected 0 findings when port 22 closed, got %d", len(res))
	}

	// WritableSSHDirChain
	sshDirChain := &WritableSSHDirChain{}
	posDir := &models.ScanReport{
		SSHKeys:            []models.SSHKeyResult{{Path: "/root/.ssh", Type: ".ssh directory", TargetUser: "root", IsDangerous: true}},
		NetworkConnections: []models.NetworkConnectionResult{{LocalPort: 22, State: "LISTEN"}},
	}
	if res := sshDirChain.Evaluate(posDir); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 WritableSSHDir: expected 1 confirmed finding, got %+v", res)
	}
	negDir := &models.ScanReport{
		SSHKeys:            []models.SSHKeyResult{{Path: "/root/.ssh", Type: ".ssh directory", TargetUser: "root", IsDangerous: false}},
		NetworkConnections: []models.NetworkConnectionResult{{LocalPort: 22, State: "LISTEN"}},
	}
	if res := sshDirChain.Evaluate(negDir); len(res) != 0 {
		t.Errorf("T2.2.3 WritableSSHDir: expected 0 findings, got %d", len(res))
	}

	// SessionHijackChain
	sessionChain := &SessionHijackChain{}
	posSession := &models.ScanReport{
		SessionHijack: []models.SessionHijackResult{{Path: "/tmp/tmux-0/default", TargetUser: "root", IsDangerous: true}},
	}
	if res := sessionChain.Evaluate(posSession); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SessionHijack: expected 1 confirmed finding, got %+v", res)
	}
	negSession := &models.ScanReport{
		SessionHijack: []models.SessionHijackResult{{Path: "/tmp/tmux-1000/default", TargetUser: "nobody", IsDangerous: false}},
	}
	if res := sessionChain.Evaluate(negSession); len(res) != 0 {
		t.Errorf("T2.2.3 SessionHijack: expected 0 findings, got %d", len(res))
	}

	// PAMRootChain
	pamChain := &PAMRootChain{}
	posPam := &models.ScanReport{
		PAMResults: []models.PAMResult{{Path: "/etc/pam.d/su", Type: "pam_permit", IsDangerous: true, RiskLevel: "100% CONFIRMED"}},
	}
	if res := pamChain.Evaluate(posPam); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 PAMRoot: expected 1 confirmed finding, got %+v", res)
	}
	negPam := &models.ScanReport{
		PAMResults: []models.PAMResult{{Path: "/etc/pam.d/su", IsDangerous: false}},
	}
	if res := pamChain.Evaluate(negPam); len(res) != 0 {
		t.Errorf("T2.2.3 PAMRoot: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_AuthX11ProcAndSudoDropinChains tests X11, ProcEnv, SudoersDropin, and ShellRC chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_AuthX11ProcAndSudoDropinChains(t *testing.T) {
	// XAuthoritySessionChain
	xChain := &XAuthoritySessionChain{}
	posX := &models.ScanReport{
		XAuthority: []models.XAuthorityResult{{Path: "/root/.Xauthority", TargetUser: "root", IsDangerous: true}},
	}
	if res := xChain.Evaluate(posX); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 XAuthority: expected 1 confirmed finding, got %+v", res)
	}
	negX := &models.ScanReport{
		XAuthority: []models.XAuthorityResult{{Path: "/root/.Xauthority", IsDangerous: false}},
	}
	if res := xChain.Evaluate(negX); len(res) != 0 {
		t.Errorf("T2.2.3 XAuthority: expected 0 findings, got %d", len(res))
	}

	// ProcEnvTokenChain
	peChain := &ProcEnvTokenChain{}
	posPe := &models.ScanReport{
		ProcEnvResults: []models.ProcEnvResult{{ProcessName: "app", PID: 1234, IsDangerous: true, RiskLevel: "100% CONFIRMED"}},
	}
	if res := peChain.Evaluate(posPe); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 ProcEnvToken: expected 1 confirmed finding, got %+v", res)
	}
	negPe := &models.ScanReport{
		ProcEnvResults: []models.ProcEnvResult{{ProcessName: "safe", PID: 1234, IsDangerous: false}},
	}
	if res := peChain.Evaluate(negPe); len(res) != 0 {
		t.Errorf("T2.2.3 ProcEnvToken: expected 0 findings, got %d", len(res))
	}

	// SudoersDropinChain
	sudoChain := &SudoersDropinChain{}
	posSudo := &models.ScanReport{
		SudoersDropin: []models.SudoersDropinResult{{Path: "/etc/sudoers.d/99-pwn", IsDangerous: true}},
	}
	if res := sudoChain.Evaluate(posSudo); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SudoersDropin: expected 1 confirmed finding, got %+v", res)
	}
	if res := sudoChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 SudoersDropin: expected 0 findings on empty report, got %d", len(res))
	}

	// ShellRCPoisonChain
	rcChain := &ShellRCPoisonChain{}
	posRc := &models.ScanReport{
		ShellRC: []models.ShellRCResult{{Path: "/root/.bashrc", RiskLevel: "CRITICAL"}},
	}
	if res := rcChain.Evaluate(posRc); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 ShellRCPoison: expected 1 confirmed finding, got %+v", res)
	}
	if res := rcChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 ShellRCPoison: expected 0 findings on empty report, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_AuthMotdSudoTokenAndPwdReuseChains tests MOTD, sudo token, and password reuse chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_AuthMotdSudoTokenAndPwdReuseChains(t *testing.T) {
	// MotdProfiledChain
	motdChain := &MotdProfiledChain{}
	posMotd := &models.ScanReport{
		Writeable: []models.WriteableResult{{Path: "/etc/update-motd.d/00-header", Type: "update-motd.d file", IsDangerous: true}},
	}
	if res := motdChain.Evaluate(posMotd); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 MotdProfiled: expected 1 confirmed finding, got %+v", res)
	}
	if res := motdChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 MotdProfiled: expected 0 findings on empty report, got %d", len(res))
	}

	// SudoTokenTTYChain
	tokenChain := &SudoTokenTTYChain{}
	posToken := &models.ScanReport{
		SudoTokens: []models.SudoTokenResult{{Path: "/var/run/sudo/ts/root", Vector: "Active Sudo Token", IsDangerous: true}},
	}
	if res := tokenChain.Evaluate(posToken); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SudoTokenTTY: expected 1 confirmed finding, got %+v", res)
	}
	negToken := &models.ScanReport{
		SudoTokens: []models.SudoTokenResult{{Path: "/var/run/sudo/ts/root", IsDangerous: false}},
	}
	if res := tokenChain.Evaluate(negToken); len(res) != 0 {
		t.Errorf("T2.2.3 SudoTokenTTY: expected 0 findings, got %d", len(res))
	}

	// PasswordReuseChain
	pwdChain := &PasswordReuseChain{}
	posPwd := &models.ScanReport{
		TargetUser: "root",
		HistorySecrets: []models.HistorySecretResult{
			{HistoryFile: "/root/.bash_history", User: "root", Command: "mysql -u root -pSecret123!"},
		},
	}
	if res := pwdChain.Evaluate(posPwd); len(res) < 1 {
		t.Errorf("T2.2.2 PasswordReuse: expected at least 1 finding, got %+v", res)
	}
	if res := pwdChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 PasswordReuse: expected 0 findings on empty report, got %d", len(res))
	}
}
