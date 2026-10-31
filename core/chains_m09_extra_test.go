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

// TestT2_2_2_And_T2_2_3_ServicesFsCoreChains tests service, NFS, Polkit, EnvFile, and blank auth chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_ServicesFsCoreChains(t *testing.T) {
	// WritableServiceChain
	svcChain := &WritableServiceChain{}
	posSvc := &models.ScanReport{Writeable: []models.WriteableResult{{Type: "Writable Systemd Service", Path: "/etc/systemd/system/pwn.service"}}}
	if res := svcChain.Evaluate(posSvc); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 WritableService: expected 1 confirmed finding, got %+v", res)
	}
	negSvc := &models.ScanReport{Writeable: []models.WriteableResult{{Type: "Regular File", Path: "/tmp/foo"}}}
	if res := svcChain.Evaluate(negSvc); len(res) != 0 {
		t.Errorf("T2.2.3 WritableService: expected 0 findings, got %d", len(res))
	}

	// NfsNoRootSquashChain
	nfsChain := &NfsNoRootSquashChain{}
	posNfs := &models.ScanReport{NFSExports: []models.NFSExportResult{{IsDangerous: true, HasNoRootSquash: true, Path: "/exports"}}}
	if res := nfsChain.Evaluate(posNfs); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 NfsNoRootSquash: expected 1 confirmed finding, got %+v", res)
	}
	negNfs := &models.ScanReport{NFSExports: []models.NFSExportResult{{IsDangerous: false, HasNoRootSquash: false}}}
	if res := nfsChain.Evaluate(negNfs); len(res) != 0 {
		t.Errorf("T2.2.3 NfsNoRootSquash: expected 0 findings, got %d", len(res))
	}

	// PolkitDangerousRulesChain
	pkChain := &PolkitDangerousRulesChain{}
	posPk := &models.ScanReport{PolkitRules: []models.PolkitRuleResult{{IsDangerous: true, FilePath: "/etc/polkit-1/rules.d/49.rules", Action: "exec"}}}
	if res := pkChain.Evaluate(posPk); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 PolkitRules: expected 1 confirmed finding, got %+v", res)
	}
	negPk := &models.ScanReport{PolkitRules: []models.PolkitRuleResult{{IsDangerous: false}}}
	if res := pkChain.Evaluate(negPk); len(res) != 0 {
		t.Errorf("T2.2.3 PolkitRules: expected 0 findings, got %d", len(res))
	}

	// EnvFileRootChain
	envChain := &EnvFileRootChain{}
	posEnv := &models.ScanReport{EnvFileResults: []models.EnvFileResult{{IsWritable: true, InjectionType: "LD_PRELOAD", ServiceName: "app", EnvFilePath: "/etc/default/app"}}}
	if res := envChain.Evaluate(posEnv); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 EnvFileRoot: expected 1 confirmed finding, got %+v", res)
	}
	negEnv := &models.ScanReport{EnvFileResults: []models.EnvFileResult{{IsWritable: false}}}
	if res := envChain.Evaluate(negEnv); len(res) != 0 {
		t.Errorf("T2.2.3 EnvFileRoot: expected 0 findings, got %d", len(res))
	}

	// ServiceBlankAuthChain
	blankChain := &ServiceBlankAuthChain{}
	posBlank := &models.ScanReport{Services: []models.ServiceAuditResult{{IsDangerous: true, ServiceName: "redis"}}}
	if res := blankChain.Evaluate(posBlank); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 ServiceBlankAuth: expected 1 confirmed finding, got %+v", res)
	}
	negBlank := &models.ScanReport{Services: []models.ServiceAuditResult{{IsDangerous: false}}}
	if res := blankChain.Evaluate(negBlank); len(res) != 0 {
		t.Errorf("T2.2.3 ServiceBlankAuth: expected 0 findings, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_ServicesFsPolicyAndOverrideChains tests DBus, override, udev, package, and fstab chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_ServicesFsPolicyAndOverrideChains(t *testing.T) {
	// DBusPolicyRootChain
	dbusChain := &DBusPolicyRootChain{}
	posDbus := &models.ScanReport{DBusPolicy: []models.DBusPolicyResult{{IsDangerous: true, ServiceName: "org.daemon", RiskLevel: "CRITICAL"}}}
	if res := dbusChain.Evaluate(posDbus); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 DBusPolicy: expected 1 confirmed finding, got %+v", res)
	}
	negDbus := &models.ScanReport{DBusPolicy: []models.DBusPolicyResult{{IsDangerous: false}}}
	if res := dbusChain.Evaluate(negDbus); len(res) != 0 {
		t.Errorf("T2.2.3 DBusPolicy: expected 0 findings, got %d", len(res))
	}

	// SystemdOverrideChain
	ovChain := &SystemdOverrideChain{}
	posOv := &models.ScanReport{SystemdOverrides: []models.SystemdOverrideResult{{IsDangerous: true, Path: "/etc/systemd/system/f.service.d/o.conf", ServiceName: "f", RiskLevel: "100% CONFIRMED"}}}
	if res := ovChain.Evaluate(posOv); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 SystemdOverride: expected 1 confirmed finding, got %+v", res)
	}
	negOv := &models.ScanReport{SystemdOverrides: []models.SystemdOverrideResult{{IsDangerous: false}}}
	if res := ovChain.Evaluate(negOv); len(res) != 0 {
		t.Errorf("T2.2.3 SystemdOverride: expected 0 findings, got %d", len(res))
	}

	// UdevRootChain
	udevChain := &UdevRootChain{}
	posUdev := &models.ScanReport{UdevResults: []models.UdevResult{{IsDangerous: true, RuleFile: "/etc/udev/rules.d/99.rules", Directive: "RUN+=", RiskLevel: "100% CONFIRMED"}}}
	if res := udevChain.Evaluate(posUdev); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 UdevRoot: expected 1 confirmed finding, got %+v", res)
	}
	negUdev := &models.ScanReport{UdevResults: []models.UdevResult{{IsDangerous: false}}}
	if res := udevChain.Evaluate(negUdev); len(res) != 0 {
		t.Errorf("T2.2.3 UdevRoot: expected 0 findings, got %d", len(res))
	}

	// PackageHookChain
	pkgChain := &PackageHookChain{}
	posPkg := &models.ScanReport{Packages: []models.PackageAuditResult{{IsDangerous: true, Name: "apt", Path: "/etc/apt/apt.conf.d/99", RiskLevel: "100% CONFIRMED"}}}
	if res := pkgChain.Evaluate(posPkg); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 PackageHook: expected 1 confirmed finding, got %+v", res)
	}
	negPkg := &models.ScanReport{Packages: []models.PackageAuditResult{{IsDangerous: false}}}
	if res := pkgChain.Evaluate(negPkg); len(res) != 0 {
		t.Errorf("T2.2.3 PackageHook: expected 0 findings, got %d", len(res))
	}

	// FstabMountChain
	fstabChain := &FstabMountChain{}
	posFs := &models.ScanReport{Fstab: []models.FstabResult{{MountPoint: "/mnt/share", FSType: "ext4", IsDangerous: true}}}
	if res := fstabChain.Evaluate(posFs); len(res) != 1 || res[0].RiskLevel != "POTENTIAL - SUID PAYLOAD DELIVERY" {
		t.Errorf("T2.2.2 FstabMount: expected 1 confirmed finding, got %+v", res)
	}
	if res := fstabChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 FstabMount: expected 0 findings on empty report, got %d", len(res))
	}
}

// TestT2_2_2_And_T2_2_3_ServicesFsGitXinetdAndMountChains tests GitHook, Xinetd, NfsLocal, and ShmSuid chains (T2.2.2/T2.2.3).
func TestT2_2_2_And_T2_2_3_ServicesFsGitXinetdAndMountChains(t *testing.T) {
	// GitHookRootChain
	gitChain := &GitHookRootChain{}
	posGit := &models.ScanReport{GitHooks: []models.GitHookResult{{RepoPath: "/opt/repo", HookName: "post-merge", HookPath: "/opt/repo/.git/hooks/post-merge", IsDangerous: true}}}
	if res := gitChain.Evaluate(posGit); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 GitHookRoot: expected 1 confirmed finding, got %+v", res)
	}
	if res := gitChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 GitHookRoot: expected 0 findings on empty report, got %d", len(res))
	}

	// XinetdRootChain
	xinetdChain := &XinetdRootChain{}
	posXinetd := &models.ScanReport{Xinetd: []models.XinetdResult{{ServiceName: "backdoor", ConfigFile: "/etc/xinetd.d/backdoor", IsDangerous: true}}}
	if res := xinetdChain.Evaluate(posXinetd); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 XinetdRoot: expected 1 confirmed finding, got %+v", res)
	}
	if res := xinetdChain.Evaluate(&models.ScanReport{}); len(res) != 0 {
		t.Errorf("T2.2.3 XinetdRoot: expected 0 findings on empty report, got %d", len(res))
	}

	// NfsLocalMountChain
	nfsLocalChain := &NfsLocalMountChain{}
	posLocal := &models.ScanReport{
		NFSExports: []models.NFSExportResult{{Path: "/shared", HasNoRootSquash: true}},
		Fstab:      []models.FstabResult{{FSType: "nfs", Device: "/shared", MountPoint: "/mnt/nfs"}},
	}
	if res := nfsLocalChain.Evaluate(posLocal); len(res) != 1 || res[0].RiskLevel != "100% CONFIRMED" {
		t.Errorf("T2.2.2 NfsLocalMount: expected 1 confirmed finding, got %+v", res)
	}
	negLocal := &models.ScanReport{
		NFSExports: []models.NFSExportResult{{Path: "/shared", HasNoRootSquash: false}},
		Fstab:      []models.FstabResult{{FSType: "ext4"}},
	}
	if res := nfsLocalChain.Evaluate(negLocal); len(res) != 0 {
		t.Errorf("T2.2.3 NfsLocalMount: expected 0 findings, got %d", len(res))
	}

	// ShmSuidDeliveryChain
	shmChain := &ShmSuidDeliveryChain{}
	posShm := &models.ScanReport{MountResults: []models.MountResult{{IsDangerous: true, MountPoint: "/dev/shm", MissingFlag: "nosuid"}}}
	if res := shmChain.Evaluate(posShm); len(res) != 1 || res[0].RiskLevel != "POTENTIAL" {
		t.Errorf("T2.2.2 ShmSuidDelivery: expected 1 confirmed finding, got %+v", res)
	}
	negShm := &models.ScanReport{MountResults: []models.MountResult{{IsDangerous: false}}}
	if res := shmChain.Evaluate(negShm); len(res) != 0 {
		t.Errorf("T2.2.3 ShmSuidDelivery: expected 0 findings, got %d", len(res))
	}
}
