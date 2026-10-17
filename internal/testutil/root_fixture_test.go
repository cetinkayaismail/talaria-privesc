package testutil_test

import (
	"path/filepath"
	"strings"
	"testing"

	"talaria/internal/testutil"
	"talaria/scanners"
)

// TestFixtureRootTreePositive verifies that every scanner honoring RootPath
// discovers deterministic findings inside MaterializeFixtureRoot without probing host /etc.
func TestFixtureRootTreePositive(t *testing.T) {
	root := testutil.MaterializeFixtureRoot(t)

	files, contents := scanners.ScanSecrets(root)
	if len(files) == 0 || len(contents) == 0 {
		t.Fatalf("ScanSecrets(%s) returned %d files, %d contents; want >0", root, len(files), len(contents))
	}
	for _, f := range files {
		if !strings.HasPrefix(f.Path, root) {
			t.Errorf("ScanSecrets escaped fixture root: %s", f.Path)
		}
	}

	rootFiles, rootContents := scanners.ScanRootSecrets(root)
	if len(rootFiles) == 0 || len(rootContents) == 0 {
		t.Fatalf("ScanRootSecrets(%s) returned %d files, %d contents; want >0", root, len(rootFiles), len(rootContents))
	}

	mailFiles, mailContents := scanners.ScanMailSpools(root)
	if len(mailFiles) == 0 || len(mailContents) == 0 {
		t.Fatalf("ScanMailSpools(%s) returned %d files, %d contents; want >0", root, len(mailFiles), len(mailContents))
	}

	suidRes, err := scanners.ScanSUID(root, false)
	if err != nil || len(suidRes) == 0 {
		t.Fatalf("ScanSUID(%s) = %d results, err=%v; want >0", root, len(suidRes), err)
	}

	sgidRes, err := scanners.ScanSGID(root)
	if err != nil || len(sgidRes) == 0 {
		t.Fatalf("ScanSGID(%s) = %d results, err=%v; want >0", root, len(sgidRes), err)
	}

	writeRes, err := scanners.ScanWriteable(root)
	if err != nil || len(writeRes) == 0 {
		t.Fatalf("ScanWriteable(%s) = %d results, err=%v; want >0", root, len(writeRes), err)
	}

	if _, err := scanners.ScanCapabilities(root); err != nil {
		t.Fatalf("ScanCapabilities(%s) unexpected error: %v", root, err)
	}
}

// TestFixtureRootTreeEmpty verifies that an empty fixture root produces zero findings
// and zero errors across all RootPath-aware scanners (T2.1.3 readiness).
func TestFixtureRootTreeEmpty(t *testing.T) {
	empty := testutil.EmptyFixtureRoot(t)

	if f, c := scanners.ScanSecrets(empty); len(f) != 0 || len(c) != 0 {
		t.Errorf("ScanSecrets(empty) = %d files, %d contents; want 0", len(f), len(c))
	}
	if f, c := scanners.ScanRootSecrets(empty); len(f) != 0 || len(c) != 0 {
		t.Errorf("ScanRootSecrets(empty) = %d files, %d contents; want 0", len(f), len(c))
	}
	if f, c := scanners.ScanMailSpools(empty); len(f) != 0 || len(c) != 0 {
		t.Errorf("ScanMailSpools(empty) = %d files, %d contents; want 0", len(f), len(c))
	}
	if res, err := scanners.ScanSUID(empty, false); err != nil || len(res) != 0 {
		t.Errorf("ScanSUID(empty) = %d, err=%v; want 0, nil", len(res), err)
	}
	if res, err := scanners.ScanSGID(empty); err != nil || len(res) != 0 {
		t.Errorf("ScanSGID(empty) = %d, err=%v; want 0, nil", len(res), err)
	}
	if res, err := scanners.ScanWriteable(empty); err != nil || len(res) != 0 {
		t.Errorf("ScanWriteable(empty) = %d, err=%v; want 0, nil", len(res), err)
	}
	if res, err := scanners.ScanCapabilities(empty); err != nil || len(res) != 0 {
		t.Errorf("ScanCapabilities(empty) = %d, err=%v; want 0, nil", len(res), err)
	}

	staticRoot := testutil.StaticFixtureRoot(t)
	if !strings.HasSuffix(staticRoot, filepath.Join("testdata", "fixture_root")) {
		t.Errorf("unexpected StaticFixtureRoot path: %s", staticRoot)
	}
}
