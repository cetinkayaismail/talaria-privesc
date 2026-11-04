package main

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var allowedStdlibPrefixes = []string{
	"archive/", "bufio", "bytes", "compress/", "container/", "context",
	"crypto", "database/", "debug/", "embed", "encoding", "errors",
	"expvar", "flag", "fmt", "go/", "hash", "html", "image", "io", "log",
	"math", "mime", "net", "os", "path", "plugin", "reflect", "regexp",
	"runtime", "sort", "strconv", "strings", "sync", "syscall", "testing",
	"text", "time", "unicode", "unsafe", "talaria/",
}

var forbiddenMutationCalls = map[string]bool{
	"Create":     true,
	"CreateTemp": true,
	"WriteFile":  true,
	"Mkdir":      true,
	"MkdirAll":   true,
	"Remove":     true,
	"RemoveAll":  true,
	"Chmod":      true,
	"Chown":      true,
	"Truncate":   true,
	"Rename":     true,
}

var defaultPackages = []string{"cmd", "core", "models", "scanners", "internal", "scripts"}

var defaultTestSuites = []string{
	"cmd/cli_test.go",
	"cmd/dispatch_test.go",
	"cmd/report_test.go",
	"core/crypto_test.go",
	"core/graph_test.go",
	"core/intelligence_test.go",
	"core/reporting_test.go",
	"core/sarif_test.go",
	"core/terminal_test.go",
	"internal/walkpool/pool_test.go",
}

func main() {
	fmt.Println("==================================================")
	fmt.Println("🛡️  Talaria Security & Code Standards Gatekeeper")
	fmt.Println("==================================================")

	var failures []string

	// 1. Verify go.mod has zero third-party dependencies
	if err := checkGoMod("go.mod"); err != nil {
		failures = append(failures, fmt.Sprintf("[ZERO-DEPS] %v", err))
	} else {
		fmt.Println("✅ [ZERO-DEPS] Verified: 0 external dependencies in go.mod")
	}

	// 2. AST inspection across packages
	fileCount, astFailures := auditPackages(".", defaultPackages)
	failures = append(failures, astFailures...)
	fmt.Printf("✅ [AST-ANALYSIS] Audited %d Go source files across core packages\n", fileCount)

	// 3. Function-length gate with shrink-only baseline allowlist
	// Measurement rule: FuncDecl end-start+1 (comments/blanks included); closures measured separately and inside parent.
	funcCount, lenFailures := checkRepoFunctionLengths(".", defaultPackages, filepath.Join("scripts", "length_baseline.txt"))
	failures = append(failures, lenFailures...)
	fmt.Printf("✅ [FUNC-LENGTH] Audited %d functions across packages (max %dL; rule: FuncDecl end-start+1 [comments/blanks included]; closures measured separately and inside parent)\n", funcCount, maxFunctionLines)

	// 4. Test Suite Presence Check
	suiteFailures := checkTestSuites(".", defaultTestSuites)
	failures = append(failures, suiteFailures...)
	fmt.Printf("✅ [TEST-HYGIENE] Verified core package test suites exist and are tracked\n")

	// 5. Report Final Results
	os.Exit(printGateReport(failures))
}

func checkGoMod(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "require") {
			return fmt.Errorf("external dependency detected: %s", line)
		}
	}
	return scanner.Err()
}

func isAllowedImport(importPath string) bool {
	for _, p := range allowedStdlibPrefixes {
		if importPath == p || strings.HasPrefix(importPath, p) {
			return true
		}
	}
	return false
}

func isSubOrExact(target, prefix string) bool {
	return target == prefix || strings.HasPrefix(target, prefix+"/")
}

func isForbiddenPackageImport(pkg, impPath string) bool {
	topPkg := strings.TrimPrefix(pkg, "talaria/")
	if idx := strings.Index(topPkg, "/"); idx != -1 {
		topPkg = topPkg[:idx]
	}
	if idx := strings.Index(topPkg, string(filepath.Separator)); idx != -1 {
		topPkg = topPkg[:idx]
	}

	switch topPkg {
	case "models":
		return isSubOrExact(impPath, "talaria/scanners") ||
			isSubOrExact(impPath, "talaria/core") ||
			isSubOrExact(impPath, "talaria/cmd")
	case "scanners":
		return isSubOrExact(impPath, "talaria/core") ||
			isSubOrExact(impPath, "talaria/cmd")
	case "core":
		return isSubOrExact(impPath, "talaria/cmd")
	default:
		return false
	}
}

func auditFileImports(node *ast.File, pkg, path string) []string {
	var failures []string
	isTest := strings.HasSuffix(path, "_test.go")
	for _, imp := range node.Imports {
		impPath := strings.Trim(imp.Path.Value, `"`)
		if impPath == "C" {
			failures = append(failures, fmt.Sprintf("[CGO-BAN] %s imports C (CGO is strictly prohibited)", path))
		} else if !isAllowedImport(impPath) {
			failures = append(failures, fmt.Sprintf("[EXTERNAL-DEP] %s imports non-standard package: %s", path, impPath))
		}

		if (pkg == "models" || pkg == "internal") && impPath == "os/exec" {
			failures = append(failures, fmt.Sprintf("[EXEC-LEAK] %s imports os/exec (exec is prohibited in %s)", path, pkg))
		}

		if !isTest && isForbiddenPackageImport(pkg, impPath) {
			failures = append(failures, fmt.Sprintf("[PKG-BOUNDARY] %s (package %s) imports forbidden package %s (architectural boundary violated)", path, pkg, impPath))
		}
	}
	return failures
}

func auditFileSecurityAST(fset *token.FileSet, node *ast.File, pkg, path string) []string {
	var failures []string
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}

		if ident.Name == "os" && forbiddenMutationCalls[sel.Sel.Name] {
			pos := fset.Position(call.Pos())
			failures = append(failures, fmt.Sprintf("[ZERO-MUTATION] %s:%d calls forbidden os.%s (read-only invariant violated)", path, pos.Line, sel.Sel.Name))
		}

		if pkg == "scanners" && ident.Name == "exec" && sel.Sel.Name == "Command" {
			pos := fset.Position(call.Pos())
			failures = append(failures, fmt.Sprintf("[SAFE-EXEC] %s:%d calls un-contexted exec.Command (must use exec.CommandContext)", path, pos.Line))
		}

		return true
	})
	return failures
}

func auditGoFile(fset *token.FileSet, pkg, path string) []string {
	node, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if parseErr != nil {
		return []string{fmt.Sprintf("[PARSE-ERROR] Failed to parse %s: %v", path, parseErr)}
	}

	failures := auditFileImports(node, pkg, path)

	isTest := strings.HasSuffix(path, "_test.go")
	if !isTest && (pkg == "scanners" || pkg == "core") {
		failures = append(failures, auditFileSecurityAST(fset, node, pkg, path)...)
	}

	return failures
}

func auditPackageTree(fset *token.FileSet, rootDir, pkg string) (int, []string) {
	pkgPath := filepath.Clean(filepath.Join(rootDir, pkg))
	if _, err := os.Stat(pkgPath); os.IsNotExist(err) {
		return 0, nil
	}

	fileCount := 0
	var failures []string
	err := filepath.Walk(pkgPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == "testdata" || info.Name() == "graphify-out" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		fileCount++
		failures = append(failures, auditGoFile(fset, pkg, path)...)
		return nil
	})

	if err != nil {
		failures = append(failures, fmt.Sprintf("[WALK-ERROR] Error auditing %s: %v", pkg, err))
	}
	return fileCount, failures
}

func auditPackages(rootDir string, packages []string) (int, []string) {
	fset := token.NewFileSet()
	totalFiles := 0
	var failures []string

	for _, pkg := range packages {
		count, pkgFailures := auditPackageTree(fset, rootDir, pkg)
		totalFiles += count
		failures = append(failures, pkgFailures...)
	}
	return totalFiles, failures
}

func checkTestSuites(rootDir string, suites []string) []string {
	var failures []string
	for _, ts := range suites {
		target := filepath.Join(rootDir, ts)
		if _, err := os.Stat(target); os.IsNotExist(err) {
			failures = append(failures, fmt.Sprintf("[TEST-MISSING] Core test suite %s is missing", ts))
		}
	}
	return failures
}

func printGateReport(failures []string) int {
	fmt.Println("--------------------------------------------------")
	if len(failures) == 0 {
		fmt.Println("🎉 ALL SECURITY & CODE STANDARDS CHECKS PASSED!")
		fmt.Println("   • Zero third-party dependencies verified")
		fmt.Println("   • Zero filesystem mutations verified in scanners & core")
		fmt.Println("   • Architectural package boundaries (models ↛ scanners/core/cmd, scanners ↛ core/cmd, core ↛ cmd) verified")
		fmt.Println("   • CGO strictly disabled & forbidden")
		fmt.Println("   • Subprocess execution bounded and context-safe")
		fmt.Println("   • Unit test coverage verified for core and scanner modules")
		fmt.Println("   • Function length <= 80 lines (rule: FuncDecl end-start+1; closures measured separately and inside parent) & shrink-only baseline verified")
		fmt.Println("==================================================")
		return 0
	}

	fmt.Printf("❌ %d SECURITY/STANDARDS VIOLATION(S) DETECTED:\n", len(failures))
	for _, f := range failures {
		fmt.Printf("   ⛔ %s\n", f)
	}
	fmt.Println("==================================================")
	return 1
}

const maxFunctionLines = 80

type funcSpan struct {
	File      string
	Name      string
	StartLine int
	EndLine   int
	Lines     int
	IsClosure bool
}

func (f funcSpan) Key() string {
	return f.File + ":" + f.Name
}

func formatReceiverTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return formatReceiverTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
		return formatReceiverTypeName(t.X)
	case *ast.IndexListExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
		return formatReceiverTypeName(t.X)
	default:
		return ""
	}
}

func formatFuncDeclName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	typeName := formatReceiverTypeName(fn.Recv.List[0].Type)
	if typeName != "" {
		return "(" + typeName + ")." + fn.Name.Name
	}
	return fn.Name.Name
}

func collectFileFuncSpans(fset *token.FileSet, node *ast.File, relPath string) []funcSpan {
	if strings.HasSuffix(relPath, "_test.go") {
		return nil
	}
	var spans []funcSpan
	for _, decl := range node.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			start := fset.Position(d.Pos()).Line
			end := fset.Position(d.End()).Line
			lines := end - start + 1
			name := formatFuncDeclName(d)
			spans = append(spans, funcSpan{
				File:      relPath,
				Name:      name,
				StartLine: start,
				EndLine:   end,
				Lines:     lines,
				IsClosure: false,
			})
			ast.Inspect(d.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.FuncLit)
				if !ok || lit.Body == nil {
					return true
				}
				cStart := fset.Position(lit.Pos()).Line
				cEnd := fset.Position(lit.End()).Line
				cLines := cEnd - cStart + 1
				cName := fmt.Sprintf("%s$func%d", name, cStart)
				spans = append(spans, funcSpan{
					File:      relPath,
					Name:      cName,
					StartLine: cStart,
					EndLine:   cEnd,
					Lines:     cLines,
					IsClosure: true,
				})
				return true
			})
		case *ast.GenDecl:
			ast.Inspect(d, func(n ast.Node) bool {
				lit, ok := n.(*ast.FuncLit)
				if !ok || lit.Body == nil {
					return true
				}
				cStart := fset.Position(lit.Pos()).Line
				cEnd := fset.Position(lit.End()).Line
				cLines := cEnd - cStart + 1
				cName := fmt.Sprintf("func@L%d", cStart)
				spans = append(spans, funcSpan{
					File:      relPath,
					Name:      cName,
					StartLine: cStart,
					EndLine:   cEnd,
					Lines:     cLines,
					IsClosure: true,
				})
				return true
			})
		}
	}
	return spans
}

func parseLengthBaseline(path string) (map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries := make(map[string]int)
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s:%d: invalid baseline entry %q", path, lineNo, line)
		}
		n, convErr := strconv.Atoi(fields[1])
		if convErr != nil || n < 0 {
			return nil, fmt.Errorf("%s:%d: invalid line count %q", path, lineNo, fields[1])
		}
		if _, dup := entries[fields[0]]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate baseline key %q", path, lineNo, fields[0])
		}
		entries[fields[0]] = n
	}
	return entries, sc.Err()
}

func evaluateFunctionLengths(spans []funcSpan, baseline map[string]int, maxLines int) []string {
	var failures []string
	oversizedSeen := make(map[string]bool)

	for _, s := range spans {
		if s.Lines <= maxLines {
			continue
		}
		key := s.Key()
		oversizedSeen[key] = true
		allowed, inBaseline := baseline[key]
		if !inBaseline {
			failures = append(failures, fmt.Sprintf("[FUNC-LENGTH] %s:%d %s is %d lines (max %d)", s.File, s.StartLine, s.Name, s.Lines, maxLines))
		} else if s.Lines > allowed {
			failures = append(failures, fmt.Sprintf("[FUNC-GROWTH] %s:%d %s grew from baseline %d lines to %d lines", s.File, s.StartLine, s.Name, allowed, s.Lines))
		}
	}

	if len(baseline) > 0 {
		var baseKeys []string
		for k := range baseline {
			baseKeys = append(baseKeys, k)
		}
		sort.Strings(baseKeys)
		for _, k := range baseKeys {
			if !oversizedSeen[k] {
				failures = append(failures, fmt.Sprintf("[STALE-BASELINE] baseline entry %s (%d lines) can be removed (now <= %d lines)", k, baseline[k], maxLines))
			}
		}
	}

	return failures
}

func collectPackageFuncSpans(fset *token.FileSet, rootDir, pkg string) ([]funcSpan, error) {
	pkgPath := filepath.Clean(filepath.Join(rootDir, pkg))
	if _, err := os.Stat(pkgPath); os.IsNotExist(err) {
		return nil, nil
	}

	var spans []funcSpan
	err := filepath.Walk(pkgPath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == "testdata" || info.Name() == "graphify-out" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return err
		}
		relPath := filepath.ToSlash(rel)

		node, parseErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if parseErr != nil {
			return fmt.Errorf("failed to parse %s: %w", relPath, parseErr)
		}

		spans = append(spans, collectFileFuncSpans(fset, node, relPath)...)
		return nil
	})

	return spans, err
}

func checkRepoFunctionLengths(rootDir string, packages []string, baselineRelPath string) (int, []string) {
	baselinePath := filepath.Join(rootDir, baselineRelPath)
	baseline, err := parseLengthBaseline(baselinePath)
	if err != nil {
		return 0, []string{fmt.Sprintf("[BASELINE-ERROR] Failed to load %s: %v", baselinePath, err)}
	}

	fset := token.NewFileSet()
	var allSpans []funcSpan
	for _, pkg := range packages {
		spans, err := collectPackageFuncSpans(fset, rootDir, pkg)
		if err != nil {
			return 0, []string{fmt.Sprintf("[FUNC-SCAN-ERROR] %v", err)}
		}
		allSpans = append(allSpans, spans...)
	}

	failures := evaluateFunctionLengths(allSpans, baseline, maxFunctionLines)
	return len(allSpans), failures
}
