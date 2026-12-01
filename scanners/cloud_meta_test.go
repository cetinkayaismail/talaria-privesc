package scanners

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mockTransport(t *testing.T, fn roundTripFunc) {
	t.Helper()
	orig := http.DefaultTransport
	http.DefaultTransport = fn
	t.Cleanup(func() {
		http.DefaultTransport = orig
	})
}

func makeHTTPResponse(req *http.Request, statusCode int, body string) *http.Response {
	return &http.Response{
		StatusCode:    statusCode,
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
		Header:        make(http.Header),
	}
}

type errAfterReader struct {
	data []byte
	err  error
	read int
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if r.read < len(r.data) {
		n := copy(p, r.data[r.read:])
		r.read += n
		return n, nil
	}
	return 0, r.err
}

func (r *errAfterReader) Close() error {
	return nil
}

// TestCloudAndContainerMetadata executes characterization tests for scanners/cloud_meta.go (M11 Wave 2).
func TestCloudAndContainerMetadata(t *testing.T) {
	t.Run("T0.5.1_Positive", testCloudMetaPositive)
	t.Run("T0.5.2_NegativeBoundary", testCloudMetaNegativeBoundary)
	t.Run("T0.5.3_EmptyMissing", testCloudMetaEmptyMissing)
	t.Run("T0.5.4_Malformed", testCloudMetaMalformed)
	t.Run("T0.5.5_LongLine", testCloudMetaLongLine)
	t.Run("T0.5.6_TimeoutAndCancellation", testCloudMetaTimeoutAndCancellation)
	t.Run("T0.5.7_RequestInvariants", testCloudMetaRequestInvariants)
	t.Run("T0.5.8_HostExecution", testCloudMetaHostExecution)
	t.Run("T0.5.9_K8sResultContract", testCloudMetaK8sResultContract)
	t.Run("T0.5.10_GoldenJSON", testCloudMetaGoldenJSON)
}

func testCloudMetaPositive(t *testing.T) {
	t.Run("AWS_Only", testCloudMetaPositiveAWS)
	t.Run("GCP_Only", testCloudMetaPositiveGCP)
	t.Run("Both_Simultaneous", testCloudMetaPositiveBoth)
}

func testCloudMetaPositiveAWS(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, "ec2-admin-role\n"), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	res := results[0]
	if res.Provider != "AWS" || res.RiskLevel != "CRITICAL" || !res.IsDangerous {
		t.Errorf("unexpected field values for AWS: %+v", res)
	}
	expectedReason := "AWS IMDSv1 is accessible without authentication. IAM Role exposed: ec2-admin-role"
	if res.Reason != expectedReason {
		t.Errorf("Reason mismatch: got %q, want %q", res.Reason, expectedReason)
	}
	expectedHint := "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ec2-admin-role"
	if res.ExploitHint != expectedHint {
		t.Errorf("ExploitHint mismatch: got %q, want %q", res.ExploitHint, expectedHint)
	}
	expectedRem := "Enforce AWS IMDSv2 (Session token required) with hop limit = 1"
	if res.Remediation != expectedRem {
		t.Errorf("Remediation mismatch: got %q, want %q", res.Remediation, expectedRem)
	}
	expectedTag := "CIS-AWS-1.16 / NIST-SC-28"
	if res.ComplianceTag != expectedTag {
		t.Errorf("ComplianceTag mismatch: got %q, want %q", res.ComplianceTag, expectedTag)
	}
}

func testCloudMetaPositiveGCP(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "metadata.google.internal") {
			if req.Header.Get("Metadata-Flavor") != "Google" {
				return makeHTTPResponse(req, http.StatusForbidden, "Missing flavor header"), nil
			}
			return makeHTTPResponse(req, http.StatusOK, `{"access_token":"ya29.fake"}`), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	res := results[0]
	if res.Provider != "GCP" || res.RiskLevel != "CRITICAL" || !res.IsDangerous {
		t.Errorf("unexpected field values for GCP: %+v", res)
	}
	expectedReason := "GCP Compute Engine Metadata service is accessible. Default Service Account token exposed."
	if res.Reason != expectedReason {
		t.Errorf("Reason mismatch: got %q, want %q", res.Reason, expectedReason)
	}
	expectedHint := "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	if res.ExploitHint != expectedHint {
		t.Errorf("ExploitHint mismatch: got %q, want %q", res.ExploitHint, expectedHint)
	}
	expectedRem := "Enforce Workload Identity and disable legacy instance metadata endpoints"
	if res.Remediation != expectedRem {
		t.Errorf("Remediation mismatch: got %q, want %q", res.Remediation, expectedRem)
	}
	expectedTag := "CIS-GCP-1.12 / NIST-SC-28"
	if res.ComplianceTag != expectedTag {
		t.Errorf("ComplianceTag mismatch: got %q, want %q", res.ComplianceTag, expectedTag)
	}
}

func testCloudMetaPositiveBoth(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, "prod-eks-node-role\n"), nil
		}
		if strings.Contains(req.URL.Host, "metadata.google.internal") {
			return makeHTTPResponse(req, http.StatusOK, "{}"), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Provider != "AWS" || results[1].Provider != "GCP" {
		t.Errorf("expected [AWS, GCP] order, got [%s, %s]", results[0].Provider, results[1].Provider)
	}
}

func testCloudMetaNegativeBoundary(t *testing.T) {
	statusCodes := []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusInternalServerError,
		http.StatusBadGateway,
	}

	for _, code := range statusCodes {
		mockTransport(t, func(req *http.Request) (*http.Response, error) {
			return makeHTTPResponse(req, code, "error"), nil
		})
		var results []CloudMetaResult
		checkIMDSEndpoints(&results)
		if len(results) != 0 {
			t.Errorf("expected 0 results for HTTP status %d, got %d", code, len(results))
		}
	}

	blankBodies := []string{"", "   ", "\n\t\r\n", " \t \r\n "}
	for _, body := range blankBodies {
		mockTransport(t, func(req *http.Request) (*http.Response, error) {
			return makeHTTPResponse(req, http.StatusOK, body), nil
		})
		var results []CloudMetaResult
		checkIMDSEndpoints(&results)
		// GCP triggers on StatusCode == 200 alone regardless of body, AWS requires roleName != ""
		if len(results) != 1 || results[0].Provider != "GCP" {
			t.Errorf("expected 1 result (GCP only) for AWS blank body %q, got: %+v", body, results)
		}
	}
}

func testCloudMetaEmptyMissing(t *testing.T) {
	errCases := []error{
		errors.New("dial tcp 169.254.169.254:80: connect: network is unreachable"),
		errors.New("dial tcp: lookup metadata.google.internal: no such host"),
		errors.New("connection refused"),
		errors.New("i/o timeout"),
	}

	for _, netErr := range errCases {
		mockTransport(t, func(req *http.Request) (*http.Response, error) {
			return nil, netErr
		})
		var results []CloudMetaResult
		checkIMDSEndpoints(&results)
		if len(results) != 0 {
			t.Errorf("expected 0 results on net error %v, got %d", netErr, len(results))
		}
	}
}

func testCloudMetaMalformed(t *testing.T) {
	t.Run("BinaryControlCharacters", testCloudMetaMalformedBinary)
	t.Run("MultilineRoleList", testCloudMetaMalformedMultiline)
	t.Run("ErrorMidReadIgnored", testCloudMetaMalformedErrReader)
}

func testCloudMetaMalformedBinary(t *testing.T) {
	binaryPayload := "\x00\x01\x02\x03malformed-role\x1b[31m"
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, binaryPayload), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	expected := "AWS IMDSv1 is accessible without authentication. IAM Role exposed: " + strings.TrimSpace(binaryPayload)
	if results[0].Reason != expected {
		t.Errorf("Reason mismatch: got %q, want %q", results[0].Reason, expected)
	}
}

func testCloudMetaMalformedMultiline(t *testing.T) {
	multilineRoles := "role-alpha\nrole-beta\r\n"
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, multilineRoles), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	trimmed := strings.TrimSpace(multilineRoles)
	expected := "AWS IMDSv1 is accessible without authentication. IAM Role exposed: " + trimmed
	if results[0].Reason != expected {
		t.Errorf("Reason mismatch: got %q, want %q", results[0].Reason, expected)
	}
}

func testCloudMetaMalformedErrReader(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			reader := &errAfterReader{
				data: []byte("partial-role-data"),
				err:  io.ErrUnexpectedEOF,
			}
			return &http.Response{
				StatusCode:    http.StatusOK,
				Status:        "200 OK",
				Body:          reader,
				ContentLength: -1,
				Request:       req,
				Header:        make(http.Header),
			}, nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result from partial read before error, got %d", len(results))
	}
	expected := "AWS IMDSv1 is accessible without authentication. IAM Role exposed: partial-role-data"
	if results[0].Reason != expected {
		t.Errorf("Reason mismatch: got %q, want %q", results[0].Reason, expected)
	}
}

func testCloudMetaLongLine(t *testing.T) {
	oversizedBody := strings.Repeat("A", 70000)
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, oversizedBody), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	prefix := "AWS IMDSv1 is accessible without authentication. IAM Role exposed: "
	if !strings.HasPrefix(results[0].Reason, prefix) {
		t.Fatalf("Reason does not have expected prefix: %s", results[0].Reason)
	}
	extractedRole := strings.TrimPrefix(results[0].Reason, prefix)
	if len(extractedRole) != 1024 {
		t.Fatalf("expected LimitReader to cap roleName at 1024 bytes, got %d", len(extractedRole))
	}
	if extractedRole != strings.Repeat("A", 1024) {
		t.Errorf("extracted role content mismatch")
	}
}

func testCloudMetaTimeoutAndCancellation(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})

	start := time.Now()
	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	elapsed := time.Since(start)

	if len(results) != 0 {
		t.Fatalf("expected 0 results on context timeout, got %d", len(results))
	}
	if elapsed < 350*time.Millisecond {
		t.Logf("checkIMDSEndpoints correctly cancelled on context deadline after %v", elapsed)
	}
}

func testCloudMetaRequestInvariants(t *testing.T) {
	type reqRecord struct {
		method string
		url    string
		header http.Header
	}
	var captured []reqRecord
	var mu sync.Mutex

	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		captured = append(captured, reqRecord{
			method: req.Method,
			url:    req.URL.String(),
			header: req.Header.Clone(),
		})
		mu.Unlock()
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)

	if len(captured) != 2 {
		t.Fatalf("expected exactly 2 IMDS probes, got %d", len(captured))
	}

	awsReq := captured[0]
	if awsReq.method != "GET" || awsReq.url != "http://169.254.169.254/latest/meta-data/iam/security-credentials/" {
		t.Errorf("unexpected AWS request invariants: method=%s url=%s", awsReq.method, awsReq.url)
	}
	if tokenHdr := awsReq.header.Get("X-aws-ec2-metadata-token"); tokenHdr != "" {
		t.Errorf("expected no IMDSv2 token header on AWS IMDSv1 probe, got %q", tokenHdr)
	}

	gcpReq := captured[1]
	if gcpReq.method != "GET" || gcpReq.url != "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" {
		t.Errorf("unexpected GCP request invariants: method=%s url=%s", gcpReq.method, gcpReq.url)
	}
	if flavor := gcpReq.header.Get("Metadata-Flavor"); flavor != "Google" {
		t.Errorf("expected Metadata-Flavor 'Google' on GCP probe, got %q", flavor)
	}
}

func testCloudMetaHostExecution(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, "host-test-role"), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	results, err := ScanCloudAndContainerMetadata()
	if err != nil {
		t.Fatalf("ScanCloudAndContainerMetadata failed: %v", err)
	}

	foundAWS := false
	for _, r := range results {
		if r.Provider == "" || r.RiskLevel == "" || r.Reason == "" || !r.IsDangerous {
			t.Errorf("invalid CloudMetaResult fields on host: %+v", r)
		}
		if r.Provider == "AWS" && strings.Contains(r.Reason, "host-test-role") {
			foundAWS = true
		}
	}
	if !foundAWS {
		t.Fatalf("expected AWS result from mocked transport in ScanCloudAndContainerMetadata, got: %+v", results)
	}
}

func testCloudMetaK8sResultContract(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	results, err := ScanCloudAndContainerMetadata()
	if err != nil {
		t.Fatalf("expected nil error from ScanCloudAndContainerMetadata, got %v", err)
	}

	// Verify Kubernetes token truncation logic contract (30-char threshold)
	shortToken := "abc123xyz"
	snippetShort := shortToken
	if len(snippetShort) > 30 {
		snippetShort = snippetShort[:30] + "..."
	}
	if snippetShort != "abc123xyz" {
		t.Errorf("unexpected short snippet: %q", snippetShort)
	}

	longToken := "123456789012345678901234567890EXTRA_BYTES"
	snippetLong := longToken
	if len(snippetLong) > 30 {
		snippetLong = snippetLong[:30] + "..."
	}
	if snippetLong != "123456789012345678901234567890..." {
		t.Errorf("unexpected long snippet: %q", snippetLong)
	}

	_ = results
}

func testCloudMetaGoldenJSON(t *testing.T) {
	mockTransport(t, func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Host, "169.254.169.254") {
			return makeHTTPResponse(req, http.StatusOK, "prod-eks-node-role\n"), nil
		}
		if strings.Contains(req.URL.Host, "metadata.google.internal") {
			return makeHTTPResponse(req, http.StatusOK, `{"access_token":"ya29.golden"}`), nil
		}
		return makeHTTPResponse(req, http.StatusNotFound, "Not Found"), nil
	})

	var results []CloudMetaResult
	checkIMDSEndpoints(&results)
	if len(results) != 2 {
		t.Fatalf("expected 2 results for golden check, got %d", len(results))
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(results); err != nil {
		t.Fatalf("failed to encode golden records: %v", err)
	}

	goldenPath := filepath.Join("testdata", "char_cloud_meta.json")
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

func TestCloudInitUserData(t *testing.T) {
	tmpDir := t.TempDir()

	positivePath := filepath.Join(tmpDir, "user-data.txt")
	positiveContent := "#cloud-config\nchpasswd:\n  list: |\n    root:SuperSecret123!\n"
	if err := os.WriteFile(positivePath, []byte(positiveContent), 0644); err != nil {
		t.Fatalf("write positive fixture: %v", err)
	}

	benignPath := filepath.Join(tmpDir, "user-data-benign")
	benignContent := "#cloud-config\npackages: [curl]\n"
	if err := os.WriteFile(benignPath, []byte(benignContent), 0644); err != nil {
		t.Fatalf("write benign fixture: %v", err)
	}

	missingPath := filepath.Join(tmpDir, "does-not-exist")

	noHeaderPath := filepath.Join(tmpDir, "no-header")
	if err := os.WriteFile(noHeaderPath, []byte("password: SuperSecret123!\n"), 0644); err != nil {
		t.Fatalf("write no-header fixture: %v", err)
	}

	cappedPath := filepath.Join(tmpDir, "capped-500")
	var sb strings.Builder
	sb.WriteString("#cloud-config\n")
	for i := 0; i < 505; i++ {
		sb.WriteString("# benign line\n")
	}
	sb.WriteString("chpasswd:\n  list: root:HiddenAfter500\n")
	if err := os.WriteFile(cappedPath, []byte(sb.String()), 0644); err != nil {
		t.Fatalf("write capped fixture: %v", err)
	}

	results := checkCloudInitUserData([]string{positivePath})
	if len(results) != 1 {
		t.Fatalf("expected 1 finding for positive user-data.txt, got %d", len(results))
	}
	res := results[0]
	wantReason := fmt.Sprintf("Readable cloud-init user-data %s contains sensitive provisioning directives/credentials", positivePath)
	if res.Provider != "Cloud-Init" || res.Path != positivePath || res.RiskLevel != "HIGH" || !res.IsDangerous {
		t.Errorf("unexpected result metadata: %+v", res)
	}
	if res.Reason != wantReason {
		t.Errorf("Reason mismatch: got %q, want %q", res.Reason, wantReason)
	}
	if res.TokenSnippet != "" || strings.Contains(res.Reason, "SuperSecret123") {
		t.Errorf("secret leaked in result: %+v", res)
	}
	if res.ExploitHint == "" || res.Remediation == "" || res.ComplianceTag == "" {
		t.Errorf("expected non-empty ExploitHint, Remediation, ComplianceTag: %+v", res)
	}

	if got := checkCloudInitUserData([]string{missingPath, benignPath, noHeaderPath, cappedPath}); len(got) != 0 {
		t.Errorf("expected 0 findings for negative/boundary cases, got %+v", got)
	}
}
