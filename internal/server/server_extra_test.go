package server_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
)

func makeCfg(apiKey, hmacSecret, apiBase string, models []string) server.Config {
	return server.Config{
		Name:       "bob",
		APIKey:     apiKey,
		HMACSecret: hmacSecret,
		APIBase:    apiBase,
		// Pin identity so tests that use a plain fakeUpstream (profileResp == "")
		// don't hit /admin/v1/profile and get an unexpected 500.
		InstanceID: "test-inst",
		TeamID:     "test-team",
		Models:     models,
		MaxRetries: 1,
	}
}

func TestEmbeddings(t *testing.T) {
	fu := &fakeUpstream{t: t}
	fu.embedResp = `{"object":"list","data":[],"model":"emb"}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"emb"}))
	base := startServer(t, s)

	body := `{"model":"emb","input":"hello"}`
	resp := mustPost(t, base+"/v1/embeddings", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestCompletions_Returns501(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"model"}))
	base := startServer(t, s)

	body := `{"model":"model","prompt":"hi"}`
	resp := mustPost(t, base+"/v1/completions", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", resp.StatusCode)
	}
}

func TestResponses_ForwardsToChat(t *testing.T) {
	fu := &fakeUpstream{t: t}
	fu.chatResp = `{"id":"x","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"premium"}))
	base := startServer(t, s)

	body := `{"model":"premium","input":"hello"}`
	resp := mustPost(t, base+"/v1/responses", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestResponses_NotInAllowList(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"premium"}))
	base := startServer(t, s)

	body := `{"model":"other","input":"hello"}`
	resp := mustPost(t, base+"/v1/responses", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestModels_NoAllowList_QueriesUpstream(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, nil))
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/models")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestReload_MethodNotAllowed(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"m"}))
	base := startServer(t, s)

	resp := mustGet(t, base+"/management/reload")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", resp.StatusCode)
	}
}

func TestNewServer_InvalidRetryDelay(t *testing.T) {
	_, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		RetryDelay: "bad-duration",
	}, nil)
	if err == nil {
		t.Fatal("expected parse error for invalid retry_delay")
	}
}

func TestNewServer_NegativeRetryDelay(t *testing.T) {
	_, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		RetryDelay: "-1s",
	}, nil)
	if err == nil {
		t.Fatal("expected error for negative retry_delay")
	}
}

func TestPort(t *testing.T) {
	if got := server.Port(9001); got != "9001" {
		t.Errorf("Port(9001) = %q, want 9001", got)
	}
}

func TestResponses_ArrayInput(t *testing.T) {
	fu := &fakeUpstream{t: t}
	fu.chatResp = `{"id":"x","choices":[]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, []string{"premium"}))
	base := startServer(t, s)

	// input as array of messages.
	body := `{"model":"premium","input":[{"role":"user","content":"hi"}]}`
	resp := mustPost(t, base+"/v1/responses", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestModels_HandleError(t *testing.T) {
	// Upstream returns error on models endpoint.
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`) //nolint:errcheck
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	// Empty allow-list → will query upstream.
	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, nil))
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/models")
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Errorf("expected non-200 when upstream models fail")
	}
}

// TestModels_UpstreamJSONError exercises the silent-failure bug: when the
// upstream /inference/v1/model/info returns a non-2xx status with a valid JSON
// error body (e.g. {"error":"Forbidden"}), the response has no "data" field.
// Without a status-code guard, json.Decode succeeds with an empty slice and
// listModels returns ([], nil), causing handleModels to respond HTTP 200 with
// an empty model list — silently hiding the real upstream error.
func TestModels_UpstreamJSONError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		// Realistic IBM Bob error: valid JSON, non-2xx, no "data" field.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"Forbidden","message":"user does not have permission"}`) //nolint:errcheck
	})
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`) //nolint:errcheck
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	// Empty allow-list → listModels must query upstream and propagate the error.
	s := newServer(t, makeCfg(makeJWTKey(), "s", upstreamSrv.URL, nil))
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/models")
	resp.Body.Close()
	// Must NOT silently return 200 with an empty list when upstream errors.
	if resp.StatusCode == http.StatusOK {
		t.Errorf("GET /v1/models returned HTTP 200 when upstream returned 403 JSON error; " +
			"expected a non-200 status (fetchModels must check the upstream status code)")
	}
}

func TestChat_PinnedInstanceAndTeam(t *testing.T) {
	var capturedInstance, capturedTeam string
	mux := http.NewServeMux()
	mux.HandleFunc("/inference/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		capturedInstance = r.Header.Get("x-instance-id")
		capturedTeam = r.Header.Get("x-team-id")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","choices":[]}`))
	})
	upstreamSrv := httptest.NewServer(mux)
	defer upstreamSrv.Close()

	s, err := server.New(server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		InstanceID: "pinned-inst",
		TeamID:     "pinned-team",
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
	if capturedInstance != "pinned-inst" {
		t.Errorf("x-instance-id = %q, want pinned-inst", capturedInstance)
	}
	if capturedTeam != "pinned-team" {
		t.Errorf("x-team-id = %q, want pinned-team", capturedTeam)
	}
}
