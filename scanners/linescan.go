package scanners

import (
	"bufio"
	"io"
)

const (
	// lineScanInitialBuf is the starting buffer size (matches bufio's default).
	lineScanInitialBuf = 64 * 1024
	// lineScanMaxToken is the largest single token the scanner will buffer.
	// Lines longer than this are delivered as consecutive chunks instead of
	// aborting the scan.
	lineScanMaxToken = 1024 * 1024
)

// newLineScanner returns a line-oriented bufio.Scanner that never silently
// aborts on long lines.
//
// The default bufio.Scanner stops with bufio.ErrTooLong on the first line
// longer than 64 KB. Because callers loop on `for sc.Scan()`, every line after
// that point was silently skipped — a single long line (minified JSON, a
// base64 blob, a padded history entry) hid all content after it.
//
// This scanner grows its buffer up to lineScanMaxToken and, past that limit,
// emits the oversized line as successive chunks so scanning always continues.
func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, lineScanInitialBuf), lineScanMaxToken)
	sc.Split(scanLinesTolerant)
	return sc
}

// scanLinesTolerant behaves like bufio.ScanLines, except that when the buffer
// is completely full without a newline it returns the buffered bytes as a
// token instead of requesting more data (which would trigger ErrTooLong).
func scanLinesTolerant(data []byte, atEOF bool) (advance int, token []byte, err error) {
	advance, token, err = bufio.ScanLines(data, atEOF)
	if advance == 0 && token == nil && err == nil && len(data) >= lineScanMaxToken {
		return len(data), data, nil
	}
	return advance, token, err
}
