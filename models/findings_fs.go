package models

// SUIDResult holds findings for SUID binaries.
type SUIDResult struct {
	Path                 string   `json:"path"`
	IsDangerous          bool     `json:"is_dangerous"`
	Reason               string   `json:"reason,omitempty"`
	WritableLibraryPaths []string `json:"writable_library_paths,omitempty"`
	ExploitHint          string   `json:"exploit_hint,omitempty"`
	Remediation          string   `json:"remediation,omitempty"`
	ComplianceTag        string   `json:"compliance_tag,omitempty"`
}

// SGIDResult holds findings for SGID binaries.
type SGIDResult struct {
	Path          string `json:"path"`
	OwnerGroup    string `json:"owner_group,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason,omitempty"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// CapabilityResult is exported for main.go reporting.
type CapabilityResult struct {
	Path          string `json:"path"`
	Capabilities  string `json:"capabilities"`
	IsDangerous   bool   `json:"is_dangerous"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// WriteableResult represents a writable file or directory security finding.
type WriteableResult struct {
	Path            string `json:"path"`
	Owner           string `json:"owner,omitempty"`
	OwnerUID        int    `json:"owner_uid,omitempty"`
	CurrentUserOwns bool   `json:"current_user_owns"`
	IsExecutable    bool   `json:"is_executable"`
	IsDangerous     bool   `json:"is_dangerous"`
	Type            string `json:"type,omitempty"` // Writable (Own), Writable (Root), Writable (Other User), SUID Writable
	RiskLevel       string `json:"risk_level"`     // CRITICAL, HIGH, MEDIUM, LOW
	Reason          string `json:"reason"`
	Remediation     string `json:"remediation,omitempty"`
	ComplianceTag   string `json:"compliance_tag,omitempty"`
}

// FilePermissionResult must be a match for report headers this important for json reports.
type FilePermissionResult struct {
	Path            string `json:"path"`
	Permissions     string `json:"permissions"`
	Owner           string `json:"owner,omitempty"`
	OwnerUID        int    `json:"owner_uid,omitempty"`
	IsWorldWritable bool   `json:"is_world_writable"`
	IsGroupWritable bool   `json:"is_group_writable"`
	IsWorldReadable bool   `json:"is_world_readable"`
	CanWrite        bool   `json:"can_write"`
	IsDangerous     bool   `json:"is_dangerous"`
	Issue           string `json:"issue"`
	Remediation     string `json:"remediation,omitempty"`
	ComplianceTag   string `json:"compliance_tag,omitempty"`
}

// FilePermExploitResult - made fully compatible with main.go.
type FilePermExploitResult struct {
	Path                  string   `json:"path"`
	Owner                 string   `json:"owner"`
	OwnerUID              int      `json:"owner_uid"`
	Group                 string   `json:"group"`
	GroupGID              int      `json:"group_gid"`
	Permissions           string   `json:"permissions"`
	HasSUID               bool     `json:"has_suid"`
	HasSGID               bool     `json:"has_sgid"`
	HasStickyBit          bool     `json:"has_sticky_bit"`
	IsDangerous           bool     `json:"is_dangerous"`
	ExploitMethod         string   `json:"exploit_method"`
	PotentialAttackVector string   `json:"potential_attack_vector"`
	RelativePathCommands  []string `json:"relative_path_commands,omitempty"`
	CurrentUserUID        int      `json:"current_user_uid"`
	UnusedBits            string   `json:"unused_bits,omitempty"`
	Remediation           string   `json:"remediation,omitempty"`
	ComplianceTag         string   `json:"compliance_tag,omitempty"`
}

// ELFRPathResult represents an ELF binary RPATH / RUNPATH security finding.
type ELFRPathResult struct {
	Path          string `json:"path"`
	TagType       string `json:"tag_type"`   // RPATH or RUNPATH
	Value         string `json:"value"`      // Tag value string
	RiskLevel     string `json:"risk_level"` // CRITICAL, HIGH, MEDIUM
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// FstabResult represents a security misconfiguration finding within /etc/fstab persistent mount configuration.
type FstabResult struct {
	Device        string `json:"device"`
	MountPoint    string `json:"mount_point"`
	FSType        string `json:"fs_type"`
	Options       string `json:"options"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// MountResult represents a temporary or shared memory mount flag auditing finding.
type MountResult struct {
	MountPoint    string `json:"mount_point"`
	FSType        string `json:"fs_type"`
	Options       string `json:"options"`
	MissingFlag   string `json:"missing_flag"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// TmpfilesResult represents a security misconfiguration or writable component in systemd-tmpfiles.
type TmpfilesResult struct {
	Path          string `json:"path"`
	Type          string `json:"type"` // "writable-dir", "writable-conf", "dangerous-directive"
	LineNumber    int    `json:"line_number,omitempty"`
	Directive     string `json:"directive,omitempty"`
	Target        string `json:"target,omitempty"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// PATHHijackResult holds findings for writable or unsafe directories in $PATH.
type PATHHijackResult struct {
	Directory     string `json:"directory"`
	IsWriteable   bool   `json:"is_writeable"`
	IsEmpty       bool   `json:"is_empty"`
	IsDot         bool   `json:"is_dot"`
	IsDangerous   bool   `json:"is_dangerous"`
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// WildcardResult represents a detected wildcard injection vulnerability.
type WildcardResult struct {
	SourceFile    string `json:"source_file"`           // Cron file, systemd service, or script path
	ScriptPath    string `json:"script_path,omitempty"` // Target script being executed
	Command       string `json:"command"`               // Exact command line with wildcard
	VulnerableCmd string `json:"vulnerable_cmd"`        // tar, rsync, chown, chmod, 7z, zip
	WorkingDir    string `json:"working_dir"`           // Working directory of command / script
	RiskLevel     string `json:"risk_level"`            // CRITICAL, HIGH, MEDIUM
	IsWritableDir bool   `json:"is_writable_dir"`       // Whether current user can plant files in working dir
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// PythonHijackResult represents a detected Python library or path hijacking vulnerability.
type PythonHijackResult struct {
	Type          string `json:"type"`                  // "Writable Search Path", "Writable Script Directory", "Shadowable Standard Library"
	Path          string `json:"path"`                  // Directory or file path that is writable
	ScriptName    string `json:"script_name,omitempty"` // Root script affected (if applicable)
	RiskLevel     string `json:"risk_level"`            // CRITICAL, HIGH, MEDIUM
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// VenvWrapResult represents a vulnerable virtualenv or wrapper script finding.
type VenvWrapResult struct {
	Path          string `json:"path"`
	TargetType    string `json:"target_type"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}

// GitHookResult represents an audit finding for a privileged Git repository with user-writable hooks.
type GitHookResult struct {
	RepoPath      string `json:"repo_path"`
	HookPath      string `json:"hook_path"`
	HookName      string `json:"hook_name"`
	OwnerUID      int    `json:"owner_uid"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}
