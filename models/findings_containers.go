package models

// ContainerEscapeResult holds findings about container environments and escape vectors.
type ContainerEscapeResult struct {
	Vector        string `json:"vector"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// DBusPolicyResult holds a finding from the D-Bus system policy scanner.
// Severity is tiered: CRITICAL (CVE match), HIGH (wildcard allow + running),
// MEDIUM (permissive policy + running, Polkit status unconfirmed), INFO (policy
// loose but service not running or only console-accessible).
type DBusPolicyResult struct {
	ConfigFile     string   `json:"config_file"`
	ServiceName    string   `json:"service_name"`
	RiskLevel      string   `json:"risk_level"`
	IsDangerous    bool     `json:"is_dangerous"`
	ServiceRunning bool     `json:"service_running"`
	AllowRules     []string `json:"allow_rules,omitempty"`
	ExploitHint    string   `json:"exploit_hint,omitempty"`
	CVENote        string   `json:"cve_note,omitempty"`
	Reason         string   `json:"reason"`
	Remediation    string   `json:"remediation,omitempty"`
	ComplianceTag  string   `json:"compliance_tag,omitempty"`
}

// SubUIDResult represents an unprivileged namespace or subuid/subgid allocation finding.
type SubUIDResult struct {
	Type          string `json:"type"`
	TargetUser    string `json:"target_user"`
	StartID       int64  `json:"start_id"`
	Count         int64  `json:"count"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// SnapAuditResult represents an audit finding for a vulnerable or misconfigured snapd/flatpak component.
type SnapAuditResult struct {
	Path          string `json:"path"`
	Binary        string `json:"binary"`
	Version       string `json:"version"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	CVE           string `json:"cve,omitempty"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// DockerSocketResult represents an accessible container runtime UNIX socket on the host.
type DockerSocketResult struct {
	Path           string `json:"path"`
	Type           string `json:"type"`
	SocketOwnerUID int    `json:"socket_owner_uid"`
	SocketOwnerGID int    `json:"socket_owner_gid"`
	RiskLevel      string `json:"risk_level"`
	Reason         string `json:"reason"`
	ExploitHint    string `json:"exploit_hint,omitempty"`
	Remediation    string `json:"remediation,omitempty"`
	ComplianceTag  string `json:"compliance_tag,omitempty"`
	IsDangerous    bool   `json:"is_dangerous"`
}
