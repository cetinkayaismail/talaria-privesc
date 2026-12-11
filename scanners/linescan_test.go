package scanners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Positive: a secret placed after a >64KB line must still be detected.
func TestAnalyzeFileContent_SecretAfterLongLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.conf")
	content := "data=" + strings.Repeat("A", 70*1024) + "\n" +
		"AWS_KEY=" + "AKIA" + "IOSFODNN7EXAMPLQ\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := analyzeFileContent(p, "app.conf")
	if !strings.Contains(got, "AWS Access Key ID") {
		t.Fatalf("expected AWS key detection after a 70KB line, got %q", got)
	}
}

// Positive: lines beyond the 1 MiB token cap are chunked, not fatal.
func TestNewLineScanner_OversizedLineContinues(t *testing.T) {
	input := strings.Repeat("x", lineScanMaxToken+10) + "\nlast-line\n"
	sc := newLineScanner(strings.NewReader(input))
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scanner aborted with error: %v", err)
	}
	if len(lines) == 0 || lines[len(lines)-1] != "last-line" {
		t.Fatalf("expected scanning to reach 'last-line', got %d tokens", len(lines))
	}
}

// Negative: a benign file with a long line and no secrets yields no finding.
func TestAnalyzeFileContent_LongLineNoSecret(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bundle.txt")
	content := strings.Repeat("lorem ipsum ", 8*1024) + "\nplain text line\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := analyzeFileContent(p, "bundle.txt"); got != "" {
		t.Fatalf("expected no finding for benign long-line file, got %q", got)
	}
}

// Negative: normal short lines are tokenized identically to bufio.ScanLines.
func TestNewLineScanner_NormalLinesUnchanged(t *testing.T) {
	sc := newLineScanner(strings.NewReader("a\r\nb\nc"))
	var got []string
	for sc.Scan() {
		got = append(got, sc.Text())
	}
	if strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("unexpected tokens: %v", got)
	}
}
