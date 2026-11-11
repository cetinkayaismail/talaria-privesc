package scanners

import (
	"bytes"
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestGroups executes characterization tests for scanners/groups.go (M11 Wave 2).
func TestGroups(t *testing.T) {
	InitUserContext()
	origCtx := cachedUserCtx
	t.Cleanup(func() {
		cachedUserCtx = origCtx
	})

	t.Run("T0.5.1_Positive", testGroupsPositive)
	t.Run("T0.5.2_NegativeBoundary", testGroupsNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testGroupsEmptyMissing)
	t.Run("T0.5.4_Malformed", testGroupsMalformed)
	t.Run("T0.5.5_LargeGIDMap", testGroupsLargeGIDMap)
	t.Run("T0.5.6_UnresolvableGIDs", testGroupsUnresolvableGIDs)
	t.Run("T0.5.7_MapInvariants", testGroupsMapInvariants)
	t.Run("T0.5.8_HostExecution", func(t *testing.T) {
		testGroupsHostExecution(t, origCtx)
	})
	t.Run("T0.5.9_UserContextAndCacheHelpers", testGroupsContextAndCacheHelpers)
	t.Run("T0.5.10_GoldenJSON", testGroupsGoldenJSON)
}

func testGroupsPositive(t *testing.T) {
	// 1. Root group (GID 0) - dangerous, no exploit hint
	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      0,
		Username: "testuser",
		GIDs:     map[int]bool{0: true},
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error scanning groups: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for root group, got %d", len(results))
	}
	res := results[0]
	if res.GroupName != "root" || !res.IsDangerous {
		t.Errorf("expected root group dangerous, got %+v", res)
	}
	if res.Reason != PrivilegedGroups["root"] {
		t.Errorf("reason mismatch: got %q, want %q", res.Reason, PrivilegedGroups["root"])
	}
	if res.ExploitHint != "" {
		t.Errorf("expected empty exploit hint for root, got %q", res.ExploitHint)
	}
	if res.Remediation != "gpasswd -d testuser root" {
		t.Errorf("unexpected remediation: %q", res.Remediation)
	}
	if res.ComplianceTag != "CIS-Linux-5.4.1 / NIST-AC-6(2)" {
		t.Errorf("unexpected compliance tag: %q", res.ComplianceTag)
	}

	testGroupsPositiveExploitBranch(t)
	testGroupsPositiveHostGroups(t)
}

func testGroupsPositiveExploitBranch(t *testing.T) {
	// Test the branch where GroupExploits[group.Name] exists
	const customHint = "test-exploit-payload --root"
	GroupExploits["root"] = customHint
	t.Cleanup(func() {
		delete(GroupExploits, "root")
	})

	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      0,
		Username: "operator",
		GIDs:     map[int]bool{0: true},
	}
	results, err := ScanGroups()
	if err != nil || len(results) != 1 {
		t.Fatalf("expected 1 result with exploit hint, err: %v, len: %d", err, len(results))
	}
	if results[0].ExploitHint != customHint {
		t.Errorf("expected ExploitHint %q, got %q", customHint, results[0].ExploitHint)
	}
	if results[0].Remediation != "gpasswd -d operator root" {
		t.Errorf("unexpected remediation: %q", results[0].Remediation)
	}
}

func testGroupsPositiveHostGroups(t *testing.T) {
	// Look up real privileged groups present on host and test ScanGroups
	gids := make(map[int]bool)
	for name := range PrivilegedGroups {
		if grp, err := user.LookupGroup(name); err == nil {
			if id, parseErr := strconv.Atoi(grp.Gid); parseErr == nil {
				gids[id] = true
			}
		}
	}
	if len(gids) == 0 {
		return
	}
	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      1000,
		Username: "auditor",
		GIDs:     gids,
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error scanning host privileged groups: %v", err)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].GroupName < results[j].GroupName })
	for _, r := range results {
		if !r.IsDangerous {
			t.Errorf("expected group %s to be dangerous", r.GroupName)
		}
		if r.Reason != PrivilegedGroups[r.GroupName] {
			t.Errorf("reason mismatch for %s: got %q, want %q", r.GroupName, r.Reason, PrivilegedGroups[r.GroupName])
		}
		if hint, ok := GroupExploits[r.GroupName]; ok && r.ExploitHint != hint {
			t.Errorf("hint mismatch for %s: got %q, want %q", r.GroupName, r.ExploitHint, hint)
		}
		if r.Remediation != "gpasswd -d auditor "+r.GroupName {
			t.Errorf("unexpected remediation for %s: %q", r.GroupName, r.Remediation)
		}
	}
}

func testGroupsNegativeBoundary(t *testing.T) {
	// 1. Synthetic unprivileged group by deleting "root" from PrivilegedGroups
	origDesc, exists := PrivilegedGroups["root"]
	if exists {
		delete(PrivilegedGroups, "root")
		t.Cleanup(func() {
			PrivilegedGroups["root"] = origDesc
		})
	}
	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      0,
		Username: "regularuser",
		GIDs:     map[int]bool{0: true},
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 non-dangerous result, got %d", len(results))
	}
	res := results[0]
	if res.GroupName != "root" || res.IsDangerous {
		t.Errorf("expected root to be marked safe when not in PrivilegedGroups, got %+v", res)
	}
	if res.Reason != "" || res.ExploitHint != "" || res.Remediation != "" || res.ComplianceTag != "" {
		t.Errorf("expected empty fields for non-privileged group, got %+v", res)
	}

	testGroupsNegativeRealUnprivileged(t)
}

func testGroupsNegativeRealUnprivileged(t *testing.T) {
	// 2. Real non-privileged group lookup (e.g. daemon, bin, sys, users, nogroup, nobody)
	candidates := []string{"daemon", "bin", "sys", "users", "nogroup", "nobody"}
	var foundGID int = -1
	var foundName string
	for _, c := range candidates {
		if grp, err := user.LookupGroup(c); err == nil {
			if id, parseErr := strconv.Atoi(grp.Gid); parseErr == nil {
				foundGID = id
				foundName = grp.Name
				break
			}
		}
	}
	if foundGID == -1 {
		return
	}
	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      foundGID,
		Username: "regularuser",
		GIDs:     map[int]bool{foundGID: true},
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error scanning unprivileged group: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result for unprivileged group %s, got %d", foundName, len(results))
	}
	r := results[0]
	if r.GroupName != foundName || r.IsDangerous || r.Reason != "" || r.Remediation != "" {
		t.Errorf("unexpected finding for benign group %s: %+v", foundName, r)
	}
}

func testGroupsEmptyMissing(t *testing.T) {
	// 1. cachedUserCtx is nil
	cachedUserCtx = nil
	res, err := ScanGroups()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected nil/empty findings when cachedUserCtx is nil, got len=%d, err=%v", len(res), err)
	}

	// 2. GIDs is nil
	cachedUserCtx = &UserContext{UID: 1000, Username: "test", GIDs: nil}
	res, err = ScanGroups()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings when GIDs is nil, got len=%d, err=%v", len(res), err)
	}

	// 3. GIDs is empty map
	cachedUserCtx = &UserContext{UID: 1000, Username: "test", GIDs: map[int]bool{}}
	res, err = ScanGroups()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings when GIDs is empty, got len=%d, err=%v", len(res), err)
	}

	// 4. Non-existent GIDs (-1, 99999999)
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "test",
		GIDs:     map[int]bool{-1: true, 99999999: true},
	}
	res, err = ScanGroups()
	if err != nil || len(res) != 0 {
		t.Fatalf("expected 0 findings for non-existent GIDs, got len=%d, err=%v", len(res), err)
	}
}

func testGroupsMalformed(t *testing.T) {
	// 1. Map entry with value `false` is still evaluated because scanner ranges over keys
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "testuser",
		GIDs:     map[int]bool{0: false},
	}
	res, err := ScanGroups()
	if err != nil || len(res) != 1 {
		t.Fatalf("expected 1 result despite false map value, got len=%d, err=%v", len(res), err)
	}
	if res[0].GroupName != "root" || !res[0].IsDangerous {
		t.Errorf("expected root finding for key 0 with value false, got %+v", res[0])
	}

	// 2. Empty username produces double-space remediation quirk: "gpasswd -d  root"
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "",
		GIDs:     map[int]bool{0: true},
	}
	res, err = ScanGroups()
	if err != nil || len(res) != 1 {
		t.Fatalf("unexpected results for empty username: %v", err)
	}
	if res[0].Remediation != "gpasswd -d  root" {
		t.Errorf("unexpected remediation quirk for empty username: %q", res[0].Remediation)
	}

	// 3. Username with spaces
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "sec ops",
		GIDs:     map[int]bool{0: true},
	}
	res, err = ScanGroups()
	if err != nil || len(res) != 1 || res[0].Remediation != "gpasswd -d sec ops root" {
		t.Errorf("unexpected remediation for username with spaces: %+v", res)
	}
}

func testGroupsLargeGIDMap(t *testing.T) {
	largeGIDs := make(map[int]bool, 501)
	largeGIDs[0] = true
	for i := 200000; i < 200500; i++ {
		largeGIDs[i] = true
	}
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "perf-test",
		GIDs:     largeGIDs,
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error scanning large GID map: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected exactly 1 finding (root) from 501 GIDs, got %d", len(results))
	}
	if results[0].GroupName != "root" || !results[0].IsDangerous {
		t.Errorf("expected finding to be dangerous root, got: %+v", results[0])
	}
}

func testGroupsUnresolvableGIDs(t *testing.T) {
	mixedGIDs := map[int]bool{
		-1:       true,
		-99:      true,
		0:        true,
		99999999: true,
		88888888: true,
	}
	cachedUserCtx = &UserContext{
		UID:      1000,
		Username: "robust-user",
		GIDs:     mixedGIDs,
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error with unresolvable GIDs: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result (root) skipping unresolvable GIDs, got %d", len(results))
	}
	if results[0].GroupName != "root" {
		t.Errorf("expected root result, got %s", results[0].GroupName)
	}
}

func testGroupsMapInvariants(t *testing.T) {
	expectedPrivileged := []string{
		"docker", "lxd", "lxc", "disk", "shadow", "adm",
		"staff", "sudo", "wheel", "root", "video", "input",
	}
	if len(PrivilegedGroups) != 12 {
		t.Errorf("expected 12 PrivilegedGroups, got %d", len(PrivilegedGroups))
	}
	for _, name := range expectedPrivileged {
		desc, ok := PrivilegedGroups[name]
		if !ok || strings.TrimSpace(desc) == "" {
			t.Errorf("missing or empty description for PrivilegedGroups[%q]", name)
		}
	}

	expectedExploits := []string{
		"docker", "lxd", "lxc", "disk", "shadow", "staff", "video", "input",
	}
	if len(GroupExploits) != 8 {
		t.Errorf("expected 8 GroupExploits, got %d", len(GroupExploits))
	}
	for _, name := range expectedExploits {
		hint, ok := GroupExploits[name]
		if !ok || strings.TrimSpace(hint) == "" {
			t.Errorf("missing or empty hint for GroupExploits[%q]", name)
		}
		if _, inPriv := PrivilegedGroups[name]; !inPriv {
			t.Errorf("GroupExploits key %q missing from PrivilegedGroups", name)
		}
	}
	for _, noHint := range []string{"sudo", "wheel", "root", "adm"} {
		if _, hasHint := GroupExploits[noHint]; hasHint {
			t.Errorf("group %q unexpectedly has exploit hint", noHint)
		}
	}
}

func testGroupsHostExecution(t *testing.T, hostCtx *UserContext) {
	// Restore real host context
	cachedUserCtx = hostCtx
	userCtx := GetUserContext()
	if userCtx == nil {
		t.Skip("skipping host execution test: GetUserContext returned nil")
	}

	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("unexpected error running ScanGroups on host: %v", err)
	}
	for _, r := range results {
		if r.GroupName == "" {
			t.Errorf("empty GroupName returned: %+v", r)
		}
		if r.IsDangerous {
			if r.Reason == "" {
				t.Errorf("dangerous group %s has empty reason", r.GroupName)
			}
			if r.ComplianceTag != "CIS-Linux-5.4.1 / NIST-AC-6(2)" {
				t.Errorf("unexpected compliance tag for %s: %s", r.GroupName, r.ComplianceTag)
			}
			expectedRem := "gpasswd -d " + userCtx.Username + " " + r.GroupName
			if r.Remediation != expectedRem {
				t.Errorf("remediation mismatch for %s: got %q, want %q", r.GroupName, r.Remediation, expectedRem)
			}
		} else {
			if r.Reason != "" || r.ExploitHint != "" || r.Remediation != "" || r.ComplianceTag != "" {
				t.Errorf("safe group %s has unexpected non-empty fields: %+v", r.GroupName, r)
			}
		}
	}
}

func testGroupsContextAndCacheHelpers(t *testing.T) {
	// Group Name Cache
	if name := CachedGroupName(0); name != "root" {
		t.Errorf("expected GID 0 to be root, got %s", name)
	}
	if name := CachedGroupName(0); name != "root" { // Cached hit
		t.Errorf("expected cached GID 0 to be root, got %s", name)
	}
	if name := CachedGroupName(99999999); name != "unknown" {
		t.Errorf("expected GID 99999999 to be unknown, got %s", name)
	}
	if name := CachedGroupName(99999999); name != "unknown" { // Cached hit
		t.Errorf("expected cached GID 99999999 to be unknown, got %s", name)
	}

	// User Name Cache
	if name := CachedUserName(0); name != "root" {
		t.Errorf("expected UID 0 to be root, got %s", name)
	}
	if name := CachedUserName(0); name != "root" { // Cached hit
		t.Errorf("expected cached UID 0 to be root, got %s", name)
	}
	if name := CachedUserName(99999999); name != "99999999" {
		t.Errorf("expected UID 99999999 fallback to string, got %s", name)
	}
	if name := CachedUserName(99999999); name != "99999999" { // Cached hit
		t.Errorf("expected cached UID 99999999 fallback, got %s", name)
	}

	testUserContextDAC(t)
}

func testUserContextDAC(t *testing.T) {
	var nilCtx *UserContext
	if nilCtx.CanWrite(0, 0, 0777) || nilCtx.CanRead(0, 0, 0777) {
		t.Error("nil UserContext should not be able to read or write")
	}

	rootCtx := &UserContext{UID: 0, GID: 0}
	if !rootCtx.CanWrite(1000, 1000, 0) || !rootCtx.CanRead(1000, 1000, 0) {
		t.Error("root (UID 0) should have full read/write access regardless of file mode")
	}

	userCtx := &UserContext{UID: 1000, GID: 1000, GIDs: map[int]bool{1000: true}}
	// Owner check
	if !userCtx.CanWrite(1000, 2000, syscall.S_IWUSR) || userCtx.CanWrite(1000, 2000, syscall.S_IWGRP) {
		t.Error("owner write check failed")
	}
	if !userCtx.CanRead(1000, 2000, syscall.S_IRUSR) || userCtx.CanRead(1000, 2000, syscall.S_IRGRP) {
		t.Error("owner read check failed")
	}

	// Group check
	if !userCtx.CanWrite(2000, 1000, syscall.S_IWGRP) || userCtx.CanWrite(2000, 1000, syscall.S_IWOTH) {
		t.Error("group write check failed")
	}
	if !userCtx.CanRead(2000, 1000, syscall.S_IRGRP) || userCtx.CanRead(2000, 1000, syscall.S_IROTH) {
		t.Error("group read check failed")
	}

	// Other check
	if !userCtx.CanWrite(2000, 2000, syscall.S_IWOTH) || userCtx.CanWrite(2000, 2000, 0) {
		t.Error("other write check failed")
	}
	if !userCtx.CanRead(2000, 2000, syscall.S_IROTH) || userCtx.CanRead(2000, 2000, 0) {
		t.Error("other read check failed")
	}
}

func testGroupsGoldenJSON(t *testing.T) {
	cachedUserCtx = &UserContext{
		UID:      1000,
		GID:      0,
		Username: "talaria-test",
		GIDs:     map[int]bool{0: true},
	}
	results, err := ScanGroups()
	if err != nil {
		t.Fatalf("ScanGroups failed: %v", err)
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].GroupName < results[j].GroupName
	})

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_groups.json")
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
