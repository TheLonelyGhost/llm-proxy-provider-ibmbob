package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// TestPickIdentity_FallbackToFirstInstance verifies that when no instance_id
// is pinned the first instance/team is selected.
func TestPickIdentity_FallbackToFirstInstance(t *testing.T) {
	fu := &fakeUpstream{t: t, expectSign: true}
	fu.profileResp = `{"instances":[
		{"instance_id":"inst-1","teams":[{"id":"team-1"}]},
		{"instance_id":"inst-2","teams":[{"id":"team-2"}]}
	]}`
	fu.chatResp = `{"id":"x","choices":[]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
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
}

// TestShouldRetryResponse_TransientMarker verifies that a 4xx with a known
// transient body marker is retried.
func TestShouldRetryResponse_TransientMarker(t *testing.T) {
	var calls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n < 2 {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, "Error getting user_id from apikey") //nolint:errcheck
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","choices":[]}`) //nolint:errcheck
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`) //nolint:errcheck
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 2,
		RetryDelay: "1ms",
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
	if atomic.LoadInt32(&calls) < 2 {
		t.Errorf("expected at least 2 calls (1 retry), got %d", calls)
	}
}

// TestProfileFetch_Fails causes the profile endpoint to return 500; the
// chat request should fail with bad gateway.
func TestProfileFetch_Fails(t *testing.T) {
	fu := &fakeUpstream{t: t, expectSign: true}
	// Leave profileResp empty → handler returns 500.
	fu.chatResp = `{"id":"x"}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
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
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 when profile fetch fails", resp.StatusCode)
	}
}

// TestEnsureSSO_Refresh verifies that an expired token with a refresh_token
// is refreshed automatically.
func TestEnsureSSO_Refresh(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	futureExp := time.Now().Add(1 * time.Hour).Unix()
	newToken := makeJWTKey()

	var refreshCalled int32
	mux := http.NewServeMux()
	mux.HandleFunc("/authn/v1/auth/refresh", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&refreshCalled, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      newToken,
			"expires_at": float64(time.Unix(futureExp, 0).UnixMilli()),
		})
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`) //nolint:errcheck
	})
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"x","choices":[]}`) //nolint:errcheck
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	tokenPath := tokenDir + "/ibmbob_bob_token.json"
	expired := &sso.Token{
		AccessToken:  "old",
		RefreshToken: "refresh-me",
		ExpiresAt:    time.Now().Add(-1 * time.Hour),
	}
	b, _ := json.Marshal(expired)
	if err := os.WriteFile(tokenPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := server.New(server.Config{
		Name:        "bob",
		HMACSecret:  "topsecret",
		APIBase:     upstreamSrv.URL,
		TokenPath:   tokenPath,
		SSOAuthBase: upstreamSrv.URL,
		Models:      []string{"premium"},
		MaxRetries:  1,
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
	if atomic.LoadInt32(&refreshCalled) != 1 {
		t.Errorf("refresh called %d times, want 1", refreshCalled)
	}
	if got := s.CurrentAccessToken(); got != newToken {
		t.Errorf("in-memory token = %q, want %q", got, newToken)
	}
}

// TestPickIdentity_EmptyInstances verifies that an empty instances list
// falls back to operator-supplied overrides.
func TestPickIdentity_EmptyInstances(t *testing.T) {
	fu := &fakeUpstream{t: t, expectSign: true}
	fu.profileResp = `{"instances":[]}`
	fu.chatResp = `{"id":"x","choices":[]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		// Operator pins override when profile is empty.
		InstanceID: "override-inst",
		TeamID:     "override-team",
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
}

// TestDoForward_AllRetriesExhausted verifies that after max_retries the last
// retryable response is returned.
func TestDoForward_AllRetriesExhausted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "server error", http.StatusInternalServerError)
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`) //nolint:errcheck
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"model"},
		MaxRetries: 2,
		RetryDelay: "1ms",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := startServer(t, s)

	body := `{"model":"model","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	// After all retries, should return upstream's 500 as-is.
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", resp.StatusCode)
	}
}

// TestListenAndServe_InvalidAddr verifies ListenAndServe returns an error
// for an invalid address.
func TestListenAndServe_InvalidAddr(t *testing.T) {
	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = s.ListenAndServe(ctx, "invalid-addr-!!!!")
	if err == nil {
		t.Fatal("expected error for invalid address")
	}
}
