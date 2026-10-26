package models

// NetworkConnectionResult stores details about local network listeners.
type NetworkConnectionResult struct {
	Protocol      string `json:"protocol"`
	LocalAddr     string `json:"local_addr"`
	LocalPort     int    `json:"local_port"`
	RemoteAddr    string `json:"remote_addr"`
	RemotePort    int    `json:"remote_port"`
	State         string `json:"state"`
	PID           int    `json:"pid"`
	ProcessName   string `json:"process_name"`
	IsDangerous   bool   `json:"is_dangerous"`
	RiskLevel     string `json:"risk_level"` // CRITICAL / HIGH / MEDIUM / INFO
	Reason        string `json:"reason"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// NFSExportResult holds the findings for a specific NFS share.
type NFSExportResult struct {
	Path            string `json:"path"`
	ExportedTo      string `json:"exported_to"`
	Options         string `json:"options"`
	HasNoRootSquash bool   `json:"has_no_root_squash"`
	HasNoAllSquash  bool   `json:"has_no_all_squash"`
	IsWritable      bool   `json:"is_writable"`
	IsDangerous     bool   `json:"is_dangerous"`
	RiskSummary     string `json:"risk_summary"`
	Remediation     string `json:"remediation,omitempty"`
	ComplianceTag   string `json:"compliance_tag,omitempty"`
}

// SocketResult holds findings for UNIX domain sockets.
type SocketResult struct {
	Path          string `json:"path"`
	Owner         string `json:"owner,omitempty"`
	OwnerUID      int    `json:"owner_uid"`
	Permissions   string `json:"permissions"`
	IsWritable    bool   `json:"is_writable"`
	IsDangerous   bool   `json:"is_dangerous"`
	Service       string `json:"service"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
}

// CloudMetaResult represents an exposed cloud credential, IMDS endpoint, or Kubernetes ServiceAccount token.
type CloudMetaResult struct {
	Provider      string `json:"provider"`
	Path          string `json:"path,omitempty"`
	RiskLevel     string `json:"risk_level"`
	Reason        string `json:"reason"`
	TokenSnippet  string `json:"token_snippet,omitempty"`
	ExploitHint   string `json:"exploit_hint,omitempty"`
	Remediation   string `json:"remediation,omitempty"`
	ComplianceTag string `json:"compliance_tag,omitempty"`
	IsDangerous   bool   `json:"is_dangerous"`
}
