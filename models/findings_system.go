package models

// CronJobResult matches your main.go expectations.
type CronJobResult struct {
	Owner           string `json:"owner"`
	Schedule        string `json:"schedule"`
	Command         string `json:"command"`
	IsRootJob       bool   `json:"is_root_job"`
	IsPrivilegedJob bool   `json:"is_privileged_job"`
	IsDangerous     bool   `json:"is_dangerous"`
	RiskLevel       string `json:"risk_level,omitempty"`
	Reason          string `json:"reason,omitempty"`
	CronFile        string `json:"cron_file,omitempty"`
	Remediation     string `json:"remediation,omitempty"`
	ComplianceTag   string `json:"compliance_tag,omitempty"`
}

// CronDirResult represents a cron or timer drop-in directory permission drift finding.
type CronDirResult struct {
	Path          string `json:"path"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// SystemdTimerResult holds findings for systemd timer units.
type SystemdTimerResult struct {
	Path          string `json:"path"`
	ServiceName   string `json:"service_name,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SystemdOverrideResult represents a misconfiguration or writable drop-in in systemd unit overrides.
type SystemdOverrideResult struct {
	Path          string `json:"path"`
	ServiceName   string `json:"service_name"`
	Type          string `json:"type"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// ServiceAuditResult holds findings for local service misconfigurations.
type ServiceAuditResult struct {
	ServiceName   string `json:"service_name"`
	Port          int    `json:"port"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// PackageAuditResult holds findings for package manager misconfigurations.
type PackageAuditResult struct {
	Name          string `json:"name"`
	Path          string `json:"path,omitempty"`
	RiskLevel     string `json:"risk_level,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	IsHookDir     bool   `json:"is_hook_dir,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// AtJobResult represents an audit finding for at daemon access, spool writability, or job tampering.
type AtJobResult struct {
	Path          string `json:"path"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// LogrotateResult holds findings from the logrotate configuration scanner (A3).
type LogrotateResult struct {
	ConfigPath      string   `json:"config_path"`
	IsWritable      bool     `json:"is_writable"`
	PostrotatePaths []string `json:"postrotate_paths,omitempty"`
	RiskLevel       string   `json:"risk_level"`
	Reason          string   `json:"reason"`
	Remediation     string   `json:"remediation,omitempty"`
	ComplianceTag   string   `json:"compliance_tag,omitempty"`
}

// EnvFileResult holds findings from the systemd EnvironmentFile scanner (A6).
//
// Attack vector: a writable EnvironmentFile referenced by a root-owned systemd
// service can be used to inject LD_PRELOAD, PATH, or arbitrary env vars that
// execute attacker-controlled code the next time the service is (re)started.
type EnvFileResult struct {
	ServiceFile   string `json:"service_file"`  // e.g. /etc/systemd/system/myapp.service
	ServiceName   string `json:"service_name"`  // e.g. myapp
	EnvFilePath   string `json:"env_file_path"` // e.g. /etc/default/myapp
	IsWritable    bool   `json:"is_writable"`
	InjectionType string `json:"injection_type"` // "LD_PRELOAD", "PATH", or "GENERIC"
	RiskLevel     string `json:"risk_level"`     // "CRITICAL" or "HIGH"
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// XinetdResult represents an audit finding for a vulnerable or writable xinetd service configuration or binary.
type XinetdResult struct {
	ConfigFile    string `json:"config_file"`
	ServiceName   string `json:"service_name"`
	ServerBinary  string `json:"server_binary,omitempty"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// UdevResult represents a udev rule or target binary writability finding.
type UdevResult struct {
	Path          string `json:"path"`
	RuleFile      string `json:"rule_file"`
	Directive     string `json:"directive"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// AuditdResult represents an audit daemon or logging system detection result.
type AuditdResult struct {
	DaemonName    string `json:"daemon_name"`
	Status        string `json:"status"`
	RuleCount     int    `json:"rule_count"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// PolkitRuleResult represents a parsed Polkit rule finding.
type PolkitRuleResult struct {
	FilePath      string `json:"file_path"`
	Action        string `json:"action"`
	Authorized    string `json:"authorized"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// ProcessResult stores information about discovered processes.
type ProcessResult struct {
	PID         int
	User        string
	UID         int
	Command     string
	IsDangerous bool
	Reason      string
	EnvSecrets  []string
}

// PtraceScopeResult holds the ptrace_scope value and whether it's exploitable.
type PtraceScopeResult struct {
	Scope       int
	IsDangerous bool
	Reason      string
}

// KernelVulnerability represents a matched kernel or userland CVE entry.
type KernelVulnerability struct {
	CVE           string            `json:"cve"`
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	MinVersion    [3]int            `json:"min_version"`
	MaxVersion    [3]int            `json:"max_version"`
	FixedIn       map[string]string `json:"fixed_in,omitempty"`
	IsCritical    bool              `json:"is_critical"`
	ExploitHint   string            `json:"exploit_hint,omitempty"`
	PatchStatus   string            `json:"patch_status,omitempty"`
	Confidence    string            `json:"confidence,omitempty"`
	Severity      string            `json:"severity,omitempty"`
	ContainerNote string            `json:"container_note,omitempty"`
	Remediation   string            `json:"remediation,omitempty"`
	ComplianceTag string            `json:"compliance_tag,omitempty"`
}

// VersionInfo represents a software version audit and its matched CVEs.
type VersionInfo struct {
	Software        string                `json:"software"`
	Version         string                `json:"version"`
	FullOutput      string                `json:"full_output,omitempty"`
	IsDangerous     bool                  `json:"is_dangerous"`
	Vulnerabilities []KernelVulnerability `json:"vulnerabilities,omitempty"`
	Remediation     string                `json:"remediation,omitempty"`
	ComplianceTag   string                `json:"compliance_tag,omitempty"`
}

// KernelConfigResult represents a dangerous kernel configuration finding.
type KernelConfigResult struct {
	ConfigKey     string `json:"config_key"`
	Value         string `json:"value"`
	RiskLevel     string `json:"risk_level"` // CRITICAL, HIGH, MEDIUM
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// SysctlResult represents a kernel hardening setting that deviates from security baselines.
type SysctlResult struct {
	Key           string `json:"key"`
	CurrentValue  string `json:"current_value"`
	ExpectedVal   string `json:"expected_val"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// LDNSSResult represents a Dynamic Linker or NSS configuration security finding.
type LDNSSResult struct {
	Path          string `json:"path"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// ModprobeResult represents a modprobe configuration or hook finding.
type ModprobeResult struct {
	Path          string `json:"path"`
	Directive     string `json:"directive,omitempty"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}
