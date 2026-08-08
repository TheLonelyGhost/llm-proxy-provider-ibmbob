package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/auth"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// makeJWTKey produces a JWT-shaped API key whose payload is valid JSON.
func makeJWTKey() string {
	payload := `{"sub":"test","iat":1700000000}`
	encoded := base64URLEncode([]byte(payload))
	return "header." + encoded + ".sig"
}

func base64URLEncode(b []byte) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var buf strings.Builder
	for i := 0; i < len(b); i += 3 {
		b0 := b[i]
		var b1, b2 byte
		if i+1 < len(b) {
			b1 = b[i+1]
		}
		if i+2 < len(b) {
			b2 = b[i+2]
		}
		buf.WriteByte(chars[b0>>2])
		buf.WriteByte(chars[(b0&3)<<4|b1>>4])
		if i+1 < len(b) {
			buf.WriteByte(chars[(b1&0xf)<<2|b2>>6])
		}
		if i+2 < len(b) {
			buf.WriteByte(chars[b2&0x3f])
		}
	}
	return buf.String()
}

// fakeUpstream is a minimal fake IBM Bob upstream for server tests.
type fakeUpstream struct {
	t           *testing.T
	expectSign  bool
	profileResp string
	chatResp    string
	embedResp   string

	profileCalls int32
	chatCalls    int32

	chatPath string
	chatBody []byte

	chatHandlerOverride http.HandlerFunc
}

func (f *fakeUpstream) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&f.profileCalls, 1)
		if f.profileResp == "" {
			http.Error(w, "no profile", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, f.profileResp) //nolint:errcheck
	})
	mux.HandleFunc("/inference/v1/chat/completions", f.handleChat)
	mux.HandleFunc("/chat/completions", f.handleChat)
	mux.HandleFunc("/embeddings", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, f.embedResp) //nolint:errcheck
	})
	mux.HandleFunc("/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"data":[{"model_name":"premium","owned_by":"ibm"}]}`) //nolint:errcheck
	})
	mux.HandleFunc("/inference/v1/model/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"data":[{"model_name":"premium","owned_by":"ibm"}]}`) //nolint:errcheck
	})
	return mux
}

func (f *fakeUpstream) handleChat(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt32(&f.chatCalls, 1)
	f.chatPath = r.URL.Path
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		f.chatBody = b
	}
	if f.expectSign {
		if r.Header.Get("x-request-timestamp") == "" || r.Header.Get("x-request-signature") == "" {
			f.t.Errorf("missing signature headers: %v", r.Header)
		}
	}
	if f.chatHandlerOverride != nil {
		f.chatHandlerOverride(w, r)
		return
	}
	if f.chatResp == "" {
		http.Error(w, "no chat response configured", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, f.chatResp) //nolint:errcheck
}

func newServer(t *testing.T, cfg server.Config) *server.Server {
	t.Helper()
	s, err := server.New(cfg, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return s
}

// startServer starts the sidecar server against the given upstream and
// returns its base URL.
func startServer(t *testing.T, s *server.Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	go func() { _ = s.Serve(ctx, ln) }()
	return "http://" + ln.Addr().String()
}

// --- tests ---

func TestHealthz(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	base := startServer(t, s)
	resp := mustGet(t, base+"/healthz")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestReload(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	base := startServer(t, s)
	resp := mustPostEmpty(t, base+"/management/reload")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestChat_AuthnBackend(t *testing.T) {
	fu := &fakeUpstream{t: t, expectSign: true}
	fu.profileResp = `{"instances":[{"instance_id":"inst-1","teams":[{"id":"team-1"}]}]}`
	fu.chatResp = `{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	base := startServer(t, s)

	body := `{"model":"premium","messages":[{"role":"user","content":"hi"}]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if fu.chatPath != "/inference/v1/chat/completions" {
		t.Errorf("upstream path = %q", fu.chatPath)
	}
}

func TestChat_NotInAllowList(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	base := startServer(t, s)

	body := `{"model":"other","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
}

func TestModels_AllowList(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"a", "b"},
		MaxRetries: 1,
	})
	base := startServer(t, s)

	resp := mustGet(t, base+"/v1/models")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d", resp.StatusCode)
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Data) != 2 {
		t.Errorf("models = %+v (want 2)", out.Data)
	}
}

func TestCompletions_AuthnBackend_Returns501(t *testing.T) {
	upstreamSrv := httptest.NewServer(new(fakeUpstream).handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	base := startServer(t, s)

	body := `{"model":"premium","prompt":"hi"}`
	resp := mustPost(t, base+"/v1/completions", body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("status = %d, want 501", resp.StatusCode)
	}
}

func TestSSO_LoadsFromDisk(t *testing.T) {
	tokenDir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", tokenDir)

	futureExp := time.Now().Add(1 * time.Hour).Unix()
	respToken := makeJWTKey() + fmt.Sprintf(".exp%d", futureExp)

	fu := &fakeUpstream{t: t, expectSign: true}
	fu.profileResp = `{"instances":[{"instance_id":"i","teams":[{"id":"t"}]}]}`
	fu.chatResp = `{"id":"x","choices":[]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	tokenPath := tokenDir + "/ibmbob_bob_token.json"
	tok := &sso.Token{
		AccessToken: makeJWTKey(),
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	}
	b, _ := json.Marshal(tok)
	if err := writeFile(t, tokenPath, b); err != nil {
		t.Fatal(err)
	}

	s := newServer(t, server.Config{
		Name:       "bob",
		HMACSecret: "topsecret",
		APIBase:    upstreamSrv.URL,
		TokenPath:  tokenPath,
		Models:     []string{"premium"},
		MaxRetries: 1,
	})
	if got := s.CurrentAccessToken(); got == "" {
		t.Error("expected token pre-loaded from disk")
	}
	_ = respToken
}

func TestNewServer_MissingHMAC_ForAuthnBackend(t *testing.T) {
	// HMAC secret is now optional; authn backends should start successfully without it.
	_, err := server.New(server.Config{
		Name:   "bob",
		APIKey: makeJWTKey(),
		// HMACSecret deliberately omitted - now optional.
	}, nil)
	if err != nil {
		t.Fatalf("expected no error when hmac_secret omitted (now optional), got: %v", err)
	}
}

func TestNewServer_InvalidRequestTimeout(t *testing.T) {
	_, err := server.New(server.Config{
		Name:           "bob",
		APIKey:         makeJWTKey(),
		HMACSecret:     "s",
		RequestTimeout: "not-a-duration",
	}, nil)
	if err == nil {
		t.Fatal("expected parse error for invalid request_timeout")
	}
}

func TestNewServer_ZeroTimeout(t *testing.T) {
	_, err := server.New(server.Config{
		Name:           "bob",
		APIKey:         makeJWTKey(),
		HMACSecret:     "s",
		RequestTimeout: "-1s",
	}, nil)
	if err == nil {
		t.Fatal("expected error for non-positive request_timeout")
	}
}

// TestKeyKindRouting_Opaque_NoHMACRequired verifies that opaque keys are accepted.
func TestKeyKindRouting_Opaque_NoHMACRequired(t *testing.T) {
	// Opaque (non-JWT) key → authn backend; hmac_secret is optional.
	_, err := server.New(server.Config{
		Name:   "bob",
		APIKey: "bob_prod_opaque",
		// HMACSecret omitted - now optional.
	}, nil)
	if err != nil {
		t.Fatalf("unexpected error for opaque key without hmac_secret: %v", err)
	}
}

// TestKeyKindRouting_Legacy_Rejected verifies that legacy sk-/pk- keys are rejected.
func TestKeyKindRouting_Legacy_Rejected(t *testing.T) {
	_, err := server.New(server.Config{
		Name:   "bob",
		APIKey: "sk-legacy",
	}, nil)
	if err == nil {
		t.Fatal("expected error for legacy sk- key")
	}
}

// writeFile writes b to path.
func writeFile(t *testing.T, path string, b []byte) error {
	t.Helper()
	import_os := func() {}
	_ = import_os
	f, err := openForWrite(path)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Verify allow-list is optional (nil = all allowed).
func TestAllowList_EmptyAllowsAll(t *testing.T) {
	fu := &fakeUpstream{t: t}
	fu.chatResp = `{"id":"x","choices":[]}`
	upstreamSrv := httptest.NewServer(fu.handler())
	defer upstreamSrv.Close()

	s := newServer(t, server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstreamSrv.URL,
		Models:     nil, // empty = allow all
		MaxRetries: 1,
	})
	base := startServer(t, s)

	body := `{"model":"any-model","messages":[]}`
	resp := mustPost(t, base+"/v1/chat/completions", body)
	resp.Body.Close()
	// allow-all: should reach upstream (or fail with bad-gateway if profile fails, but not 403)
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("empty allow-list should not return 403")
	}
}

// Verify auth.KeyKind is accessible from server (used by test helpers).
var _ = auth.KeyKindJWT
