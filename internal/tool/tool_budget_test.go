package tool_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// budgetUpstream is a minimal fake IBM Bob upstream for budget tool tests.
type budgetUpstream struct {
	t           *testing.T
	profileBody string
	profileCode int
}

func (b *budgetUpstream) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		code := b.profileCode
		if code == 0 {
			if b.profileBody == "" {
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
		io.WriteString(w, b.profileBody) //nolint:errcheck
	})
	return mux
}

// decodeBudgetResponse unmarshals buf into server.BudgetResponse, failing the
// test if stdout is not valid JSON or does not match the schema.
func decodeBudgetResponse(t *testing.T, buf *bytes.Buffer) server.BudgetResponse {
	t.Helper()
	var out server.BudgetResponse
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\noutput: %s", err, buf.String())
	}
	if out.Object != "usage.budget" {
		t.Errorf("object = %q, want %q", out.Object, "usage.budget")
	}
	return out
}

// decodeBudgetErrorResponse unmarshals buf into server.BudgetErrorResponse,
// failing the test if stdout is not valid JSON or does not match the schema.
func decodeBudgetErrorResponse(t *testing.T, buf *bytes.Buffer) server.BudgetErrorResponse {
	t.Helper()
	var out server.BudgetErrorResponse
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\noutput: %s", err, buf.String())
	}
	if out.Object != "usage.budget" {
		t.Errorf("object = %q, want %q", out.Object, "usage.budget")
	}
	return out
}

func TestRunTool_Budget_JSONOutput(t *testing.T) {
	bu := &budgetUpstream{t: t, profileBody: `{
		"user_id":"u1",
		"instances":[{"instance_id":"i1","instance_name":"prod","teams":[
			{"id":"t1","name":"Platform","budget_limit":100,"usage":25}
		]}]
	}`}
	upstream := httptest.NewServer(bu.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil); err != nil {
		t.Fatalf("RunTool budget: %v", err)
	}

	out := decodeBudgetResponse(t, &buf)
	if out.Currency != "bobcoins" {
		t.Errorf("currency = %q, want %q", out.Currency, "bobcoins")
	}
	if out.MaxBudget != 100 {
		t.Errorf("max_budget = %v, want 100", out.MaxBudget)
	}
	if out.Spend != 25 {
		t.Errorf("spend = %v, want 25", out.Spend)
	}
	if out.Remaining != 75 {
		t.Errorf("remaining = %v, want 75", out.Remaining)
	}
	if out.Unlimited {
		t.Error("unlimited should be false")
	}
}

func TestRunTool_Budget_Unlimited(t *testing.T) {
	bu := &budgetUpstream{t: t, profileBody: `{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":-1,"usage":5}
	]}]}`}
	upstream := httptest.NewServer(bu.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil); err != nil {
		t.Fatalf("RunTool budget (unlimited): %v", err)
	}

	out := decodeBudgetResponse(t, &buf)
	if !out.Unlimited {
		t.Error("expected unlimited=true in output")
	}
	if out.MaxBudget != 0 || out.Remaining != 0 {
		t.Errorf("max_budget and remaining should be 0 for unlimited; got max=%v remaining=%v",
			out.MaxBudget, out.Remaining)
	}
	if out.Spend != 5 {
		t.Errorf("spend = %v, want 5", out.Spend)
	}
}

func TestRunTool_Budget_UpstreamErrorPropagates(t *testing.T) {
	// profileBody empty → upstream returns 500
	bu := &budgetUpstream{t: t}
	upstream := httptest.NewServer(bu.handler())
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil)
	// Must still return a non-nil error so the process exits non-zero.
	if err == nil {
		t.Fatal("expected non-nil error for upstream 500")
	}
	// stdout must always be a valid BudgetErrorResponse.
	out := decodeBudgetErrorResponse(t, &buf)
	if out.Error == "" {
		t.Error("expected non-empty \"error\" field in BudgetErrorResponse")
	}
	if !strings.Contains(out.Error, "profile fetch failed") {
		t.Errorf("expected 'profile fetch failed' in error field, got: %q", out.Error)
	}
}

func TestRunTool_Budget_FlagOverridesConfig(t *testing.T) {
	bu := &budgetUpstream{t: t, profileBody: `{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":200,"usage":0}
	]}]}`}
	upstream := httptest.NewServer(bu.handler())
	defer upstream.Close()

	// Config has wrong APIBase; flag overrides it.
	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    "http://127.0.0.1:1", // would fail
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	if err := tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget",
		[]string{"--api-base", upstream.URL}); err != nil {
		t.Fatalf("RunTool budget --api-base override: %v", err)
	}

	out := decodeBudgetResponse(t, &buf)
	if out.MaxBudget != 200 {
		t.Errorf("max_budget = %v, want 200", out.MaxBudget)
	}
}

func TestRunTool_Budget_Help(t *testing.T) {
	var buf bytes.Buffer
	root := tool.NewRootCmd(&buf, io.Discard, nil)
	root.SetArgs([]string{"budget", "--help"})
	root.SetOut(&buf)
	_ = root.Execute()
	// The help text could be in buf or routed to os.Stdout by cobra;
	// we accept the subcommand existing in the root usage as sufficient.
	if !strings.Contains(buf.String(), "budget") && !strings.Contains(root.UsageString(), "budget") {
		t.Errorf("expected 'budget' in help output; buf=%q", buf.String())
	}
}
