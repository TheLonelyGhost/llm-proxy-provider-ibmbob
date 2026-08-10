package server_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
)

// budgetFakeUpstream wraps fakeUpstream and adds a profileBody field so
// individual tests can configure the profile endpoint independently without
// affecting chat or embeddings.
type budgetFakeUpstream struct {
	t           *testing.T
	profileBody string // empty → 500
	profileCode int    // 0 means use 200 (or 500 when profileBody=="")
	signChecks  bool
}

func (b *budgetFakeUpstream) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, r *http.Request) {
		if b.signChecks {
			if r.Header.Get("x-request-timestamp") == "" || r.Header.Get("x-request-signature") == "" {
				b.t.Errorf("budget: missing signing headers: %v", r.Header)
			}
		}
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
	// Minimal chat/identity stubs so the server can call ensureIdentity.
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not needed", http.StatusNotImplemented)
	})
	mux.HandleFunc("/inference/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"data":[]}`) //nolint:errcheck
	})
	return mux
}

func TestBudget_HappyPath(t *testing.T) {
	fu := &budgetFakeUpstream{t: t, signChecks: true, profileBody: `{
		"user_id": "user-42",
		"instances": [
			{"instance_id":"inst-1","instance_name":"prod","teams":[
				{"id":"team-1","name":"Platform","budget_limit":100,"usage":12.5},
				{"id":"team-2","name":"Other","budget_limit":50,"usage":1}
			]},
			{"instance_id":"inst-2","instance_name":"dev","teams":[
				{"id":"team-x","name":"Dev","budget_limit":10,"usage":0}
			]}
		]
	}`}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		InstanceID: "inst-1",
		TeamID:     "team-1",
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}

	var out server.BudgetResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}

	if out.Object != "usage.budget" {
		t.Errorf("object = %q, want %q", out.Object, "usage.budget")
	}
	if out.Currency != "bobcoins" {
		t.Errorf("currency = %q, want %q", out.Currency, "bobcoins")
	}
	if out.MaxBudget != 100 {
		t.Errorf("max_budget = %v, want 100", out.MaxBudget)
	}
	if out.Spend != 12.5 {
		t.Errorf("spend = %v, want 12.5", out.Spend)
	}
	if out.Remaining != 87.5 {
		t.Errorf("remaining = %v, want 87.5", out.Remaining)
	}
	if out.Unlimited {
		t.Error("unlimited should be false")
	}
	if out.Extras["instance_id"] != "inst-1" {
		t.Errorf("extras.instance_id = %q", out.Extras["instance_id"])
	}
	if out.Extras["team_id"] != "team-1" {
		t.Errorf("extras.team_id = %q", out.Extras["team_id"])
	}
	if out.Extras["instance_name"] != "prod" {
		t.Errorf("extras.instance_name = %q", out.Extras["instance_name"])
	}
	if out.Extras["team_name"] != "Platform" {
		t.Errorf("extras.team_name = %q", out.Extras["team_name"])
	}
	if out.Extras["user_id"] != "user-42" {
		t.Errorf("extras.user_id = %q", out.Extras["user_id"])
	}
}

func TestBudget_DefaultsToFirstInstanceAndTeam(t *testing.T) {
	fu := &budgetFakeUpstream{t: t, signChecks: true, profileBody: `{"user_id":"u","instances":[
		{"instance_id":"inst-1","teams":[
			{"id":"team-1","budget_limit":7,"usage":3}
		]},
		{"instance_id":"inst-2","teams":[{"id":"team-x","budget_limit":99,"usage":0}]}
	]}`}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	var out server.BudgetResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.MaxBudget != 7 || out.Spend != 3 || out.Remaining != 4 {
		t.Errorf("budget = %+v, want max=7 spend=3 remaining=4", out)
	}
}

func TestBudget_UnlimitedSentinel(t *testing.T) {
	fu := &budgetFakeUpstream{t: t, signChecks: true, profileBody: `{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":-1,"usage":5}
	]}]}`}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	var out server.BudgetResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.Unlimited {
		t.Error("expected unlimited=true for budget_limit=-1")
	}
	if out.MaxBudget != 0 || out.Remaining != 0 {
		t.Errorf("max_budget and remaining should be 0 for unlimited; got %+v", out)
	}
	if out.Spend != 5 {
		t.Errorf("spend = %v, want 5", out.Spend)
	}
}

func TestBudget_EmptyInstancesReturns501(t *testing.T) {
	fu := &budgetFakeUpstream{t: t, signChecks: true, profileBody: `{"instances":[]}`}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d (want 501), body = %s", resp.StatusCode, body)
	}
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Error.Code != "unsupported" {
		t.Errorf("error.code = %q, want %q", out.Error.Code, "unsupported")
	}
}

func TestBudget_NoTeamsReturns501(t *testing.T) {
	fu := &budgetFakeUpstream{t: t, signChecks: true, profileBody: `{"instances":[{"instance_id":"i","teams":[]}]}`}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d (want 501), body = %s", resp.StatusCode, body)
	}
}

func TestBudget_UpstreamErrorReturns502(t *testing.T) {
	// profileBody left empty → handler returns 500
	fu := &budgetFakeUpstream{t: t, signChecks: true}
	upstream := httptest.NewServer(fu.handler())
	defer upstream.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d (want 502), body = %s", resp.StatusCode, body)
	}
}

// TestBudget_SSO exercises the SSO mode: the budget endpoint should still
// work when the server is in SSO mode (no APIKey) and a valid token is cached.
func TestBudget_SSO_UsesAccessToken(t *testing.T) {
	var gotAuth string
	fu := &budgetFakeUpstream{t: t, profileBody: `{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":20,"usage":5}
	]}]}`}
	// Wrap the handler to capture the Authorization header.
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/v1/profile" {
			gotAuth = r.Header.Get("Authorization")
		}
		fu.handler().ServeHTTP(w, r)
	})
	upstream := httptest.NewServer(wrapped)
	defer upstream.Close()

	tokenPath := t.TempDir() + "/tok.json"
	writeTokenFile(t, tokenPath, makeJWTKey(), 3600)

	s := newServer(t, server.Config{
		Name:       "bob",
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		TokenPath:  tokenPath,
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/usage/budget")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	var out server.BudgetResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(gotAuth, "Bearer ") {
		t.Errorf("Authorization header = %q, expected Bearer token", gotAuth)
	}
}

// --- pickBudget unit tests ---

func TestPickBudget_SelectsRequestedInstanceAndTeam(t *testing.T) {
	body := []byte(`{
		"user_id":"u",
		"instances":[
			{"instance_id":"i1","instance_name":"prod","teams":[
				{"id":"t1","name":"A","budget_limit":100,"usage":10},
				{"id":"t2","name":"B","budget_limit":50,"usage":5}
			]},
			{"instance_id":"i2","teams":[{"id":"t3","budget_limit":9,"usage":1}]}
		]
	}`)
	bud, err := server.PickBudget(body, "i1", "t2")
	if err != nil {
		t.Fatal(err)
	}
	if bud.MaxBudget != 50 {
		t.Errorf("MaxBudget = %v, want 50", bud.MaxBudget)
	}
	if bud.Spend != 5 {
		t.Errorf("Spend = %v, want 5", bud.Spend)
	}
	if bud.Remaining != 45 {
		t.Errorf("Remaining = %v, want 45", bud.Remaining)
	}
}

func TestPickBudget_UnknownRequestedFallsBackToFirst(t *testing.T) {
	body := []byte(`{"instances":[
		{"instance_id":"i1","teams":[{"id":"t1","budget_limit":7,"usage":3}]},
		{"instance_id":"i2","teams":[{"id":"t2","budget_limit":99,"usage":0}]}
	]}`)
	bud, err := server.PickBudget(body, "no-such-instance", "no-such-team")
	if err != nil {
		t.Fatal(err)
	}
	// Falls back to first instance, first team.
	if bud.MaxBudget != 7 {
		t.Errorf("MaxBudget = %v, want 7 (first instance/team)", bud.MaxBudget)
	}
}

func TestPickBudget_ErrUnsupported_NoInstances(t *testing.T) {
	body := []byte(`{"instances":[]}`)
	_, err := server.PickBudget(body, "", "")
	if !errors.Is(err, server.ErrBudgetUnsupported) {
		t.Fatalf("err = %v, want ErrBudgetUnsupported", err)
	}
}

func TestPickBudget_ErrUnsupported_NoTeams(t *testing.T) {
	body := []byte(`{"instances":[{"instance_id":"i","teams":[]}]}`)
	_, err := server.PickBudget(body, "", "")
	if !errors.Is(err, server.ErrBudgetUnsupported) {
		t.Fatalf("err = %v, want ErrBudgetUnsupported", err)
	}
}

func TestPickBudget_Unlimited(t *testing.T) {
	body := []byte(`{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":-1,"usage":7}
	]}]}`)
	bud, err := server.PickBudget(body, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !bud.Unlimited {
		t.Error("expected Unlimited=true for budget_limit=-1")
	}
	if bud.MaxBudget != 0 || bud.Remaining != 0 {
		t.Errorf("max/remaining should be 0 for unlimited; got %+v", bud)
	}
	if bud.Spend != 7 {
		t.Errorf("Spend = %v, want 7", bud.Spend)
	}
}

func TestPickBudget_ExtraFields(t *testing.T) {
	body := []byte(`{
		"user_id":"uid-1",
		"instances":[{"instance_id":"iid","instance_name":"prod","teams":[
			{"id":"tid","name":"Team","budget_limit":10,"usage":2}
		]}]
	}`)
	bud, err := server.PickBudget(body, "", "")
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{
		"user_id":       "uid-1",
		"instance_id":   "iid",
		"instance_name": "prod",
		"team_id":       "tid",
		"team_name":     "Team",
	}
	for k, want := range checks {
		if got := bud.Extras[k]; got != want {
			t.Errorf("Extras[%q] = %q, want %q", k, got, want)
		}
	}
}

// writeTokenFile writes a minimal SSO token JSON with the given TTL seconds.
func writeTokenFile(t *testing.T, path, accessToken string, _ int) {
	t.Helper()
	// Write directly so we don't import sso in the test.
	content := fmt.Sprintf(`{"access_token":%q,"expires_at":%q}`,
		accessToken,
		"9999-01-01T00:00:00Z",
	)
	if err := writeFile(t, path, []byte(content)); err != nil {
		t.Fatal(err)
	}
}
