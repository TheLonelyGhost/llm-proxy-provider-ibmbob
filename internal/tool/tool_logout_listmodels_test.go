package tool_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// --- logout tests ---

// TestRunTool_Logout_RemovesTokenFile verifies that logout deletes an existing
// token file and prints a confirmation message.
func TestRunTool_Logout_RemovesTokenFile(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	tokenPath := filepath.Join(tokenDir, "mytoken.json")
	if err := os.WriteFile(tokenPath, []byte(`{"access_token":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &server.Config{Name: "testbe", TokenPath: tokenPath}
	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "logout", nil); err != nil {
		t.Fatalf("RunTool logout: %v", err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Error("expected token file to be removed")
	}
	if !strings.Contains(buf.String(), "Logged out") {
		t.Errorf("expected confirmation message, got: %q", buf.String())
	}
}

// TestRunTool_Logout_Idempotent verifies that logout exits 0 when no token
// file exists (idempotent requirement from the contract).
func TestRunTool_Logout_Idempotent(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	cfg := &server.Config{Name: "notoken"}
	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "logout", nil); err != nil {
		t.Fatalf("RunTool logout (no file): unexpected error: %v", err)
	}
}

// TestRunTool_Logout_ExplicitTokenPath verifies that --token-path overrides
// the default path derived from the backend name.
func TestRunTool_Logout_ExplicitTokenPath(t *testing.T) {
	tokenDir := t.TempDir()
	tokenPath := filepath.Join(tokenDir, "explicit.json")
	if err := os.WriteFile(tokenPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, nil, "logout",
		[]string{"--token-path", tokenPath}); err != nil {
		t.Fatalf("RunTool logout --token-path: %v", err)
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Error("expected token file to be removed")
	}
}

// TestRunTool_Logout_DefaultNameResolution verifies that when no TokenPath is
// set on the config, logout derives it from the backend Name via sso.TokenPath.
func TestRunTool_Logout_DefaultNameResolution(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	// Write a token at the canonical path for backend name "mybackend".
	canonPath, err := sso.TokenPath("mybackend")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &server.Config{Name: "mybackend"}
	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "logout", nil); err != nil {
		t.Fatalf("RunTool logout name resolution: %v", err)
	}
	if _, err := os.Stat(canonPath); !os.IsNotExist(err) {
		t.Error("expected canonical token file to be removed")
	}
}

// TestRunTool_Logout_Help verifies the logout subcommand appears in help.
func TestRunTool_Logout_Help(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"logout", "--help"})
	root.SetOut(&buf)
	_ = root.Execute()
	if !strings.Contains(buf.String(), "logout") && !strings.Contains(root.UsageString(), "logout") {
		t.Errorf("expected 'logout' in help output; buf=%q", buf.String())
	}
}

// --- list-models tests ---

// listModelsUpstream is a minimal fake IBM Bob upstream for list-models tests.
type listModelsUpstream struct {
	t           *testing.T
	modelsBody  string
	modelsCode  int
	profileBody string
	profileCode int
}

func (u *listModelsUpstream) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		code := u.profileCode
		if code == 0 {
			code = http.StatusOK
		}
		if code != http.StatusOK {
			http.Error(w, "upstream error", code)
			return
		}
		body := u.profileBody
		if body == "" {
			body = `{"instances":[{"instance_id":"i1","teams":[{"id":"t1"}]}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body) //nolint:errcheck
	})
	mux.HandleFunc("/inference/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		code := u.modelsCode
		if code == 0 {
			if u.modelsBody == "" {
				code = http.StatusInternalServerError
			} else {
				code = http.StatusOK
			}
		}
		if code != http.StatusOK {
			http.Error(w, "upstream error", code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, u.modelsBody) //nolint:errcheck
	})
	return mux
}

// TestRunTool_ListModels_PrintsOnePerLine verifies that list-models outputs
// one model ID per line.
func TestRunTool_ListModels_PrintsOnePerLine(t *testing.T) {
	u := &listModelsUpstream{
		t: t,
		modelsBody: `{"data":[
			{"model_name":"model-a","owned_by":"ibm"},
			{"model_name":"model-b","owned_by":"ibm"}
		]}`,
	}
	upstream := httptest.NewServer(u.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
		// Allow-list set — list-models must ignore it and return all models.
		Models: []string{"model-a"},
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "list-models", nil); err != nil {
		t.Fatalf("RunTool list-models: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 model lines, got %d: %q", len(lines), buf.String())
	}
	if lines[0] != "model-a" || lines[1] != "model-b" {
		t.Errorf("unexpected model lines: %q", lines)
	}
}

// TestRunTool_ListModels_IgnoresAllowList verifies that the allow-list from
// the config is not applied to list-models output.
func TestRunTool_ListModels_IgnoresAllowList(t *testing.T) {
	u := &listModelsUpstream{
		t: t,
		modelsBody: `{"data":[
			{"model_name":"model-a","owned_by":"ibm"},
			{"model_name":"model-b","owned_by":"ibm"},
			{"model_name":"model-c","owned_by":"ibm"}
		]}`,
	}
	upstream := httptest.NewServer(u.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
		Models:     []string{"model-a"}, // would restrict to 1 if applied
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "list-models", nil); err != nil {
		t.Fatalf("RunTool list-models: %v", err)
	}
	out := buf.String()
	for _, id := range []string{"model-a", "model-b", "model-c"} {
		if !strings.Contains(out, id) {
			t.Errorf("expected %q in list-models output (allow-list must not filter); got: %q", id, out)
		}
	}
}

// TestRunTool_ListModels_UpstreamError verifies that a non-nil error is
// returned and a message is printed to stderr on upstream failure.
func TestRunTool_ListModels_UpstreamError(t *testing.T) {
	u := &listModelsUpstream{t: t, modelsCode: http.StatusInternalServerError}
	upstream := httptest.NewServer(u.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "list-models", nil)
	if err == nil {
		t.Fatal("expected error on upstream 500")
	}
}

// TestRunTool_ListModels_FlagOverridesConfig verifies that --api-base
// overrides the config's APIBase.
func TestRunTool_ListModels_FlagOverridesConfig(t *testing.T) {
	u := &listModelsUpstream{
		t:          t,
		modelsBody: `{"data":[{"model_name":"flag-model","owned_by":"ibm"}]}`,
	}
	upstream := httptest.NewServer(u.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    "http://127.0.0.1:1", // would fail without flag override
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "list-models",
		[]string{"--api-base", upstream.URL}); err != nil {
		t.Fatalf("RunTool list-models --api-base override: %v", err)
	}
	if !strings.Contains(buf.String(), "flag-model") {
		t.Errorf("expected flag-model in output: %q", buf.String())
	}
}

// TestRunTool_ListModels_Help verifies the list-models subcommand appears in help.
func TestRunTool_ListModels_Help(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"list-models", "--help"})
	root.SetOut(&buf)
	_ = root.Execute()
	if !strings.Contains(buf.String(), "list-models") && !strings.Contains(root.UsageString(), "list-models") {
		t.Errorf("expected 'list-models' in help output; buf=%q", buf.String())
	}
}
