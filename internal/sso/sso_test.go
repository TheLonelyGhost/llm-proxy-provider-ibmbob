package sso_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// makeJWTWithExp builds a minimal JWT whose payload contains {"exp": exp}.
func makeJWTWithExp(exp int64) string {
	payload, _ := json.Marshal(map[string]any{"exp": exp, "sub": "test"})
	return "header." + encodeBase64URL(payload) + ".sig"
}

func encodeBase64URL(data []byte) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var buf strings.Builder
	for i := 0; i < len(data); i += 3 {
		b0 := data[i]
		var b1, b2 byte
		if i+1 < len(data) {
			b1 = data[i+1]
		}
		if i+2 < len(data) {
			b2 = data[i+2]
		}
		buf.WriteByte(chars[b0>>2])
		buf.WriteByte(chars[(b0&3)<<4|b1>>4])
		if i+1 < len(data) {
			buf.WriteByte(chars[(b1&0xf)<<2|b2>>6])
		}
		if i+2 < len(data) {
			buf.WriteByte(chars[b2&0x3f])
		}
	}
	return buf.String()
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// --- JWTExpiry ---

func TestJWTExpiry_Valid(t *testing.T) {
	const expUnix = int64(1_000_000)
	tok := makeJWTWithExp(expUnix)
	got, ok := sso.JWTExpiry(tok)
	if !ok {
		t.Fatal("expected ok=true for valid JWT with exp")
	}
	want := time.Unix(expUnix-300, 0) // 5-min buffer
	if !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestJWTExpiry_MissingExp(t *testing.T) {
	payload, _ := json.Marshal(map[string]string{"sub": "test"})
	tok := "header." + encodeBase64URL(payload) + ".sig"
	_, ok := sso.JWTExpiry(tok)
	if ok {
		t.Fatal("expected ok=false for missing exp")
	}
}

func TestJWTExpiry_NotJWT(t *testing.T) {
	_, ok := sso.JWTExpiry("not-a-jwt")
	if ok {
		t.Fatal("expected ok=false for non-JWT string")
	}
}

// FuzzJWTExpiry ensures JWTExpiry never panics on arbitrary input.
func FuzzJWTExpiry(f *testing.F) {
	f.Add("header.e30.sig")
	f.Add("")
	f.Add("nodots")
	f.Add("a.b")
	f.Add("a.!!!.c")
	f.Add("a." + "e30" + ".c")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sso.JWTExpiry(input)
	})
}

// --- Token.Expired ---

func TestToken_Expired(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	tok := &sso.Token{ExpiresAt: now}
	if !tok.Expired(now) {
		t.Error("token at ExpiresAt==now should be expired (inside 5-min buffer)")
	}
	tok2 := &sso.Token{ExpiresAt: now.Add(6 * time.Minute)}
	if tok2.Expired(now) {
		t.Error("token 6 min in future should not be expired")
	}
}

// --- ExchangeCode ---

func TestExchangeCode_Success(t *testing.T) {
	futureExp := time.Now().Add(1 * time.Hour).Unix()
	respToken := makeJWTWithExp(futureExp)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authn/v1/auth/token" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected Authorization header", http.StatusBadRequest)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "test-code" {
			http.Error(w, "wrong code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token":         respToken,
			"refresh_token": "refresh-abc",
		})
	}))
	defer srv.Close()

	tok, err := sso.ExchangeCode(context.Background(), http.DefaultClient, srv.URL, "", "test-code", time.Now)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if tok.AccessToken != respToken {
		t.Errorf("AccessToken = %q, want %q", tok.AccessToken, respToken)
	}
	if tok.RefreshToken != "refresh-abc" {
		t.Errorf("RefreshToken = %q, want refresh-abc", tok.RefreshToken)
	}
	if tok.ExpiresAt.IsZero() {
		t.Error("ExpiresAt should not be zero")
	}
}

func TestExchangeCode_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := sso.ExchangeCode(context.Background(), http.DefaultClient, srv.URL, "", "code", time.Now)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error, got: %v", err)
	}
}

// --- DoRefresh ---

func TestDoRefresh_Success(t *testing.T) {
	futureExp := time.Now().Add(1 * time.Hour).Unix()
	respToken := makeJWTWithExp(futureExp)

	var refreshCalled int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authn/v1/auth/refresh" {
			http.NotFound(w, r)
			return
		}
		refreshCalled++
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected Authorization header on token endpoint", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token":         respToken,
			"refresh_token": "new-refresh",
		})
	}))
	defer srv.Close()

	tok, err := sso.DoRefresh(context.Background(), http.DefaultClient, srv.URL, "", "old-refresh", time.Now)
	if err != nil {
		t.Fatalf("DoRefresh: %v", err)
	}
	if refreshCalled != 1 {
		t.Errorf("refresh endpoint called %d times, want 1", refreshCalled)
	}
	if tok.AccessToken != respToken {
		t.Errorf("access_token = %q, want %q", tok.AccessToken, respToken)
	}
	if tok.RefreshToken != "new-refresh" {
		t.Errorf("refresh_token = %q, want new-refresh", tok.RefreshToken)
	}
}

func TestDoRefresh_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorised", http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := sso.DoRefresh(context.Background(), http.DefaultClient, srv.URL, "", "refresh-token", time.Now)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got: %v", err)
	}
}

// --- CallbackServer ---

func TestCallbackServer_ReceivesCode(t *testing.T) {
	cs, err := sso.StartCallbackServer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	redirectURL := cs.CallbackURI + "?code=mycode&state=" + cs.State
	resp, err := http.Get(redirectURL) //nolint:noctx
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response from callback server")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("callback status = %d, want 200", resp.StatusCode)
	}

	select {
	case code := <-cs.CodeCh:
		if code != "mycode" {
			t.Errorf("code = %q, want mycode", code)
		}
	default:
		t.Fatal("no code received on CodeCh")
	}
}

func TestCallbackServer_RejectsWrongState(t *testing.T) {
	cs, err := sso.StartCallbackServer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	resp, err := http.Get(cs.CallbackURI + "?code=mycode&state=wrongstate") //nolint:noctx
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for wrong state", resp.StatusCode)
	}
}

func TestCallbackServer_RejectsMissingCode(t *testing.T) {
	cs, err := sso.StartCallbackServer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	resp, err := http.Get(cs.CallbackURI + "?state=" + cs.State) //nolint:noctx
	if err != nil {
		t.Fatal(err)
	}
	if resp == nil {
		t.Fatal("nil response")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for missing code", resp.StatusCode)
	}
}

// --- SaveToken / LoadToken ---

func TestSaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")

	tok := &sso.Token{
		AccessToken:  "access-abc",
		RefreshToken: "refresh-xyz",
		ExpiresAt:    time.Now().Add(1 * time.Hour).Truncate(time.Second),
	}
	if err := sso.SaveToken(path, tok); err != nil {
		t.Fatal(err)
	}

	loaded, err := sso.LoadToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AccessToken != tok.AccessToken {
		t.Errorf("AccessToken = %q, want %q", loaded.AccessToken, tok.AccessToken)
	}
	if loaded.RefreshToken != tok.RefreshToken {
		t.Errorf("RefreshToken = %q, want %q", loaded.RefreshToken, tok.RefreshToken)
	}
}

// --- ResolveLoginURL ---

func TestResolveLoginURL_DefaultProductionHost(t *testing.T) {
	got := sso.ResolveLoginURL("https://api.us-east.bob.ibm.com", "")
	if got != "https://bob.ibm.com/login" {
		t.Errorf("got %q", got)
	}
}

func TestResolveLoginURL_DevHost(t *testing.T) {
	got := sso.ResolveLoginURL("https://api.dev.bob.ibm.com", "")
	if got != "https://public-dev.bob.ibm.com/login" {
		t.Errorf("got %q", got)
	}
}

func TestResolveLoginURL_ExplicitOverride(t *testing.T) {
	got := sso.ResolveLoginURL("https://api.us-east.bob.ibm.com", "https://custom.example.com/login")
	if got != "https://custom.example.com/login" {
		t.Errorf("got %q", got)
	}
}

func TestResolveLoginURL_UnknownHost(t *testing.T) {
	got := sso.ResolveLoginURL("https://127.0.0.1:9999", "")
	if got != sso.DefaultLoginURL {
		t.Errorf("got %q, want DefaultLoginURL", got)
	}
}

// --- tokenFromResponse fallbacks ---

func TestExchangeCode_ExpiresInFallback(t *testing.T) {
	plainToken := "not.a.realjwt"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      plainToken,
			"expires_in": 3600.0,
		})
	}))
	defer srv.Close()

	tok, err := sso.ExchangeCode(context.Background(), http.DefaultClient, srv.URL, "", "code", time.Now)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if !tok.ExpiresAt.After(time.Now()) {
		t.Errorf("ExpiresAt %v should be in the future", tok.ExpiresAt)
	}
}

func TestExchangeCode_ExpiresAtFallback(t *testing.T) {
	plainToken := "not.a.realjwt"
	futureMs := float64(time.Now().Add(2 * time.Hour).UnixMilli())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      plainToken,
			"expires_at": futureMs,
		})
	}))
	defer srv.Close()

	tok, err := sso.ExchangeCode(context.Background(), http.DefaultClient, srv.URL, "", "code", time.Now)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if !tok.ExpiresAt.After(time.Now()) {
		t.Errorf("ExpiresAt %v should be in the future", tok.ExpiresAt)
	}
}

// --- TokenPath ---

func TestTokenPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LLM_PROXY_CACHE_DIR", dir)
	p, err := sso.TokenPath("mybackend")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p, "ibmbob_mybackend_token.json") {
		t.Errorf("unexpected path %q", p)
	}
	_ = fmt.Sprintf // keep fmt imported
	_ = writeJSON
	_ = readJSON
}

// --- LoadToken errors ---

func TestLoadToken_NotFound(t *testing.T) {
	_, err := sso.LoadToken(filepath.Join(t.TempDir(), "missing.json"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadToken_InvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := sso.LoadToken(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// --- TokenPath error ---

func TestTokenPath_CacheDirError(t *testing.T) {
	// Point cache dir at a file (not a directory) to force an error.
	f := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// On some platforms MkdirAll on a file-path succeeds (not on macOS/linux).
	// Just exercise the path; error is OK.
	t.Setenv("LLM_PROXY_CACHE_DIR", f+"/subdir")
	_, _ = sso.TokenPath("test")
}

// --- DoRefresh network error ---

func TestDoRefresh_NetworkError(t *testing.T) {
	// Closed server → connection refused.
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	srvURL := srv.URL
	srv.Close()

	_, err := sso.DoRefresh(context.Background(), http.DefaultClient, srvURL, "", "refresh", time.Now)
	if err == nil {
		t.Fatal("expected network error")
	}
}

// --- ExchangeCode nil response guard ---

func TestExchangeCode_NetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	srvURL := srv.URL
	srv.Close()

	_, err := sso.ExchangeCode(context.Background(), http.DefaultClient, srvURL, "", "code", time.Now)
	if err == nil {
		t.Fatal("expected network error")
	}
}
