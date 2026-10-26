package models

// SensitiveFileResult represents a file that matches sensitive patterns.
type SensitiveFileResult struct {
	Path          string `json:"path"`
	Type          string `json:"type"`
	RiskLevel     string `json:"risk_level"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SensitiveContentResult represents a specific credential found inside a file.
type SensitiveContentResult struct {
	Path          string `json:"path"`
	Snippet       string `json:"snippet"` // What was found: "Password: p@ssw0rd", "OpenVPN user: admin"
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SudoPrivilegeResult holds findings for sudoers privilege rules.
type SudoPrivilegeResult struct {
	Command       string `json:"command"`
	RunAs         string `json:"run_as"`
	NoPassword    bool   `json:"no_password"`
	IsDangerous   bool   `json:"is_dangerous"`
	HasSetEnv     bool   `json:"has_set_env"`
	HasLDPreload  bool   `json:"has_ld_preload"` // env_keep contains LD_PRELOAD or LD_LIBRARY_PATH
	RiskLevel     string `json:"risk_level"`     // CRITICAL, HIGH, MEDIUM, LOW
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SudoTokenResult represents a finding related to active sudo tokens, timestamp tickets, or TTY injection.
type SudoTokenResult struct {
	Vector        string `json:"vector"`
	Path          string `json:"path,omitempty"`
	RiskLevel     string `json:"risk_level"` // CRITICAL, HIGH, MEDIUM
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SudoersDropinResult represents an audit finding for a writable /etc/sudoers.d directory or drop-in file.
type SudoersDropinResult struct {
	Path          string `json:"path"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// SSHKeyResult holds findings related to SSH key theft and injection vectors.
type SSHKeyResult struct {
	Path          string `json:"path"`
	Type          string `json:"type"` // "private_key", "authorized_keys", ".ssh directory", "host_key"
	TargetUser    string `json:"target_user"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Preview       string `json:"preview,omitempty"` // First line of private key or authorized key comment
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// HistorySecretResult holds a matched sensitive shell command finding.
type HistorySecretResult struct {
	User          string `json:"user"`
	HistoryFile   string `json:"history_file"`
	LineNumber    int    `json:"line_number"`
	Command       string `json:"command"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// PAMResult represents a vulnerability or misconfiguration found in PAM policies.
type PAMResult struct {
	Path          string `json:"path"`
	Type          string `json:"type"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// GroupResult holds findings for high-privilege group memberships.
type GroupResult struct {
	GroupName     string `json:"group_name"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SessionHijackResult represents a discovered tmux/screen session hijack vector.
type SessionHijackResult struct {
	Path          string `json:"path"`
	TargetUser    string `json:"target_user"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// XAuthorityResult holds findings about readable .Xauthority files belonging to other users (A4).
type XAuthorityResult struct {
	Path          string `json:"path"`
	TargetUser    string `json:"target_user"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// ProcEnvResult represents a sensitive token or password discovered in process environment variables.
type ProcEnvResult struct {
	PID           int    `json:"pid"`
	ProcessName   string `json:"process_name"`
	Key           string `json:"key"`
	ValueSample   string `json:"value_sample"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// ShellRCResult represents an audit finding for a writable shell initialization or environment file.
type ShellRCResult struct {
	Path          string `json:"path"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}
