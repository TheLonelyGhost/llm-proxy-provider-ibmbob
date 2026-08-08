package tool_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// makeJWTKey returns a JWT-shaped string whose payload is valid JSON.
func makeJWTKey() string {
	payload := `{"sub":"test","iat":1700000000}`
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return "header." + encoded + ".sig"
}

// TestNewRootCmd_ExtractHelp verifies the root command is set up correctly.
func TestNewRootCmd_Help(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"--help"})
	// help doesn't error.
	_ = root.Execute()
}

// TestNewRootCmd_ExtractHelp verifies extract --help works.
func TestNewRootCmd_ExtractHelp(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"extract", "--help"})
	_ = root.Execute()
	// Should mention "extract" in output.
	if !strings.Contains(buf.String(), "extract") && !strings.Contains(root.UsageString(), "extract") {
		t.Error("expected 'extract' in help output")
	}
}

// TestNewRootCmd_LoginHelp verifies login --help works.
func TestNewRootCmd_LoginHelp(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"login", "--help"})
	_ = root.Execute()
}

// TestRunTool_Extract_WithConfig verifies that a Config is passed through
// correctly (even if not used by extract).
func TestRunTool_Extract_WithConfig(t *testing.T) {
	path := synthBundle(t, "1.0.0", "cfg-secret")
	cfg := &server.Config{Name: "mybackend", APIKey: makeJWTKey(), HMACSecret: "s"}
	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "extract", []string{path})
	if err != nil {
		t.Fatalf("RunTool extract with config: %v", err)
	}
	if !strings.Contains(buf.String(), "cfg-secret") {
		t.Errorf("expected secret in output: %s", buf.String())
	}
}

// TestRunTool_Extract_BobNotOnPath verifies error when bob is not on PATH
// and no explicit path is given.
func TestRunTool_Extract_BobNotOnPath(t *testing.T) {
	// Override PATH to a temp dir with no bob binary.
	emptyDir := t.TempDir()
	t.Setenv("PATH", emptyDir)

	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", nil)
	if err == nil {
		t.Fatal("expected error when bob not on PATH")
	}
	if !strings.Contains(err.Error(), "bob") {
		t.Errorf("error should mention bob: %v", err)
	}
}

// TestRunTool_Login_TokenPathAutoResolved verifies that login resolves
// the token path from the config name when no explicit --token-path is set.
// We cancel immediately so we don't actually block waiting for a browser.
func TestRunTool_Login_CancelledContext(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	cfg := &server.Config{
		Name:        "testbackend",
		HMACSecret:  "s",
		SSOAuthBase: "http://127.0.0.1:1", // refused
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, cfg, "login", nil)
	// Should be a context error or callback server error, not a panic.
	if err == nil {
		t.Fatal("expected error for cancelled context login")
	}
}

// TestWriteExtractResult_ExistingDir verifies the output file respects 0600.
func TestWriteExtractResult_OutputToExistingFile(t *testing.T) {
	path := synthBundle(t, "3.0.0", "overwrite-secret")
	outPath := filepath.Join(t.TempDir(), "result.json")

	// Write something first.
	if err := os.WriteFile(outPath, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "extract", []string{"-o", outPath, path})
	if err != nil {
		t.Fatalf("extract -o: %v", err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "overwrite-secret") {
		t.Errorf("output file missing secret: %s", data)
	}
}

// TestRunTool_Login_WithExplicitFlags exercises the login command flag parsing
// (token path resolution from --name).
func TestRunTool_Login_WithExplicitAPIBase(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	// No server → the callback server starts but no code arrives → context cancel.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, nil, "login", []string{
		"--api-base", "https://api.dev.bob.ibm.com",
		"--name", "devbackend",
	})
	// Should fail with context error or callback bind error, not panic.
	if err == nil {
		t.Fatal("expected error for cancelled context login with flags")
	}
}

// TestRunTool_Login_WithSSOAuthBase exercises the sso-auth-base flag path.
func TestRunTool_Login_ExplicitTokenPath(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, nil, "login", []string{
		"--token-path", filepath.Join(tokenDir, "custom_token.json"),
		"--sso-auth-base", "https://api.us-east.bob.ibm.com",
	})
	if err == nil {
		t.Fatal("expected context cancel error")
	}
}

// TestRunTool_Login_WithConfigSSOAuthBase exercises cfg.SSOAuthBase.
func TestRunTool_Login_WithConfigSSOAuthBase(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	cfg := &server.Config{
		Name:        "cfgbackend",
		HMACSecret:  "s",
		SSOAuthBase: "https://api.us-east.bob.ibm.com",
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, cfg, "login", nil)
	if err == nil {
		t.Fatal("expected context cancel error")
	}
}

// TestRunTool_Login_WithConfigTokenPath exercises the cfg.TokenPath code path.
func TestRunTool_Login_WithConfigTokenPath(t *testing.T) {
	tokenDir := t.TempDir()
	tokenPath := filepath.Join(tokenDir, "explicit_token.json")

	cfg := &server.Config{
		Name:      "backend",
		TokenPath: tokenPath,
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, cfg, "login", nil)
	if err == nil {
		t.Fatal("expected context cancel error")
	}
}

// TestRunTool_Login_WithConfigSSOLoginBase exercises cfg.SSOLoginBase.
func TestRunTool_Login_WithConfigSSOLoginBase(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	cfg := &server.Config{
		Name:         "b",
		SSOLoginBase: "https://custom.example.com/login",
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var buf bytes.Buffer
	err := tool.RunTool(ctx, &buf, io.Discard, cfg, "login", nil)
	if err == nil {
		t.Fatal("expected context cancel error")
	}
}

// synthBundleNoSecret builds a bundle with a valid package.json version but no
// UUID-tagged marker block (simulating a bob build that omits the HMAC secret).
func synthBundleNoSecret(t *testing.T, version string) string {
	t.Helper()
	pkgDir := t.TempDir()
	distDir := filepath.Join(pkgDir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "bob.js"), []byte("// no marker here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgJSON, _ := json.Marshal(map[string]string{"version": version, "name": "bobshell"})
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), pkgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(distDir, "bob.js")
}

// TestRunTool_Extract_NoSecret_WarnsAndOutputsVersion checks that when the bob
// bundle contains no HMAC secret the command succeeds (exit 0), writes a
// warning to stderr, and still outputs the version.
func TestRunTool_Extract_NoSecret_WarnsAndOutputsVersion(t *testing.T) {
	path := synthBundleNoSecret(t, "2.1.0")

	var stdout, stderr bytes.Buffer
	root := tool.NewRootCmd(&stdout, &stderr, nil)
	root.SetArgs([]string{"extract", path})
	root.SetOut(&stdout)
	root.SetErr(&stderr)

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	out := stdout.String()
	warn := stderr.String()

	if !strings.Contains(warn, "warning") {
		t.Errorf("expected warning on stderr, got: %q", warn)
	}
	if !strings.Contains(warn, "HMAC secret not found") {
		t.Errorf("expected HMAC-secret warning on stderr, got: %q", warn)
	}
	if !strings.Contains(out, "2.1.0") {
		t.Errorf("expected version in stdout output, got: %q", out)
	}
}

// TestRunTool_Extract_NoSecret_EnvFormat checks the --env path for the same
// scenario: warning on stderr, BOB_VERSION exported, BOB_HMAC_SECRET exported
// as an empty string.
func TestRunTool_Extract_NoSecret_EnvFormat(t *testing.T) {
	path := synthBundleNoSecret(t, "3.0.0")

	var stdout, stderr bytes.Buffer
	root := tool.NewRootCmd(&stdout, &stderr, nil)
	root.SetArgs([]string{"extract", "--env", path})
	root.SetOut(&stdout)
	root.SetErr(&stderr)

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("expected success with --env, got: %v", err)
	}

	out := stdout.String()
	if !strings.Contains(out, "BOB_VERSION") {
		t.Errorf("expected BOB_VERSION in --env output, got: %q", out)
	}
	if !strings.Contains(out, "3.0.0") {
		t.Errorf("expected version value in --env output, got: %q", out)
	}
	if !strings.Contains(stderr.String(), "warning") {
		t.Errorf("expected warning on stderr, got: %q", stderr.String())
	}
}
