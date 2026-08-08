package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// --- SSO ensure path ---

func TestEnsureSSO_TokenExpired_NoRefresh_Returns_Error(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	tokenPath := filepath.Join(tokenDir, "ibmbob_bob_token.json")
	expired := &sso.Token{
		AccessToken: "old",
		ExpiresAt:   time.Now().Add(-1 * time.Hour),
	}
	b, _ := json.Marshal(expired)
	if err := os.WriteFile(tokenPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	// SSO mode (no APIKey): server uses tokenPath.
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		TokenPath:  tokenPath,
		Models:     []string{"premium"},
		MaxRetries: 1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := startServer(t, s)

	body := `{"model":"premium","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	// Should return 401 (unauthorized) because SSO is expired.
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 for expired SSO", resp.StatusCode)
	}
}

func TestEnsureSSO_TokenValid_UsedInRequest(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	tokenPath := filepath.Join(tokenDir, "ibmbob_bob_token.json")
	validTok := &sso.Token{
		AccessToken: makeJWTKey(),
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	b, _ := json.Marshal(validTok)
	if err := os.WriteFile(tokenPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	var capturedAuth string
	fu := &fakeUpstream{t: t, expectSign: true}
	fu.profileResp = `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`
	fu.chatResp = `{"id":"x","choices":[]}`
	fu.chatHandlerOverride = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuth = r.Header.Get("Authorization")
		if r.Header.Get("x-request-timestamp") == "" || r.Header.Get("x-request-signature") == "" {
			t.Errorf("missing signature headers: %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(fu.chatResp))
	})
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		HMACSecret: "topsecret",
		APIBase:    upstreamSrv.URL,
		TokenPath:  tokenPath,
		Models:     []string{"premium"},
		MaxRetries: 1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := startServer(t, s)

	body := `{"model":"premium","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if !strings.HasPrefix(capturedAuth, "Bearer ") {
		t.Errorf("Authorization = %q; SSO token should use Bearer scheme", capturedAuth)
	}
}

// --- retry ---

func TestRetry_5xx(t *testing.T) {
	var calls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 3 {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","choices":[]}`))
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`))
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"model"},
		MaxRetries: 3,
		RetryDelay: "1ms",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := startServer(t, s)

	body := `{"model":"model","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Errorf("calls = %d, want 3 (2 failures + 1 success)", calls)
	}
}

// --- LoginURL and SSOAuthBase accessors ---

func TestServer_LoginURL(t *testing.T) {
	s, err := server.New(server.Config{
		Name:   "bob",
		APIKey: makeJWTKey(),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.LoginURL(); got == "" {
		t.Error("LoginURL should not be empty")
	}
}

func TestServer_SSOAuthBase(t *testing.T) {
	s, err := server.New(server.Config{
		Name:   "bob",
		APIKey: makeJWTKey(),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.SSOAuthBase(); got == "" {
		t.Error("SSOAuthBase should not be empty")
	}
}

func TestServer_SetCachedSSO(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	s, err := server.New(server.Config{
		Name:       "bob",
		HMACSecret: "s",
		TokenPath:  filepath.Join(tokenDir, "tok.json"),
		MaxRetries: 1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := &sso.Token{
		AccessToken: "new-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	s.SetCachedSSO(tok)
	if got := s.CurrentAccessToken(); got != "new-token" {
		t.Errorf("CurrentAccessToken = %q, want new-token", got)
	}
	s.Reload()
	if got := s.CurrentAccessToken(); got != "" {
		t.Errorf("after Reload, CurrentAccessToken = %q, want empty", got)
	}
}
