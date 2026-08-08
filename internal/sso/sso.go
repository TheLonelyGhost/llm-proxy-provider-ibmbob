// Package sso manages IBM Bob browser SSO tokens: loading, caching,
// refreshing, and the Authorization Code exchange flow.
package sso

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/paths"
)

// ErrExpired is returned when the stored SSO token has expired and no
// refresh_token is available. The operator must re-run
// `llm-proxy-provider-ibmbob --tool login` to obtain a new credential.
var ErrExpired = errors.New("ibmbob SSO token expired; run `llm-proxy ibm-bob login`")

// Token holds the IBM Bob access + refresh token pair persisted on disk
// and cached in memory. All fields use snake_case JSON keys to match the
// IBM Bob token endpoint response shape.
type Token struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Expired reports whether the token should be refreshed. Uses a 5-minute
// pre-emptive buffer matching pi-dangit-bobby's jwtExpiry behaviour.
func (t *Token) Expired(now time.Time) bool {
	return now.Add(5 * time.Minute).After(t.ExpiresAt)
}

// bobTokenResponse is the raw JSON returned by /authn/v1/auth/token and
// /authn/v1/auth/refresh.
type bobTokenResponse struct {
	Token        string  `json:"token"`
	RefreshToken string  `json:"refresh_token,omitempty"`
	ExpiresIn    float64 `json:"expires_in,omitempty"` // seconds
	ExpiresAt    float64 `json:"expires_at,omitempty"` // epoch-milliseconds
}

// TokenFromResponse normalises a bobTokenResponse into a Token.
// Expiry is computed in priority order:
//  1. JWT exp claim − 5 min
//  2. expires_at (epoch-ms) − 5 min
//  3. now + expires_in seconds (defaulting to 55 min) − 5 min
func TokenFromResponse(resp bobTokenResponse, now time.Time) (*Token, error) {
	if resp.Token == "" {
		return nil, fmt.Errorf("ibmbob SSO: empty token in response")
	}
	const buffer = 5 * time.Minute
	var expiresAt time.Time
	if t, ok := JWTExpiry(resp.Token); ok {
		expiresAt = t
	} else if resp.ExpiresAt != 0 {
		expiresAt = time.UnixMilli(int64(resp.ExpiresAt)).Add(-buffer)
	} else {
		secs := resp.ExpiresIn
		if secs <= 0 {
			secs = 55 * 60
		}
		expiresAt = now.Add(time.Duration(secs)*time.Second - buffer)
	}
	return &Token{
		AccessToken:  resp.Token,
		RefreshToken: resp.RefreshToken,
		ExpiresAt:    expiresAt,
	}, nil
}

// JWTExpiry extracts the exp claim from the JWT payload segment and returns
// the expiry time with a 5-minute pre-emptive buffer applied. Returns
// (zero, false) when the input is not a recognisable JWT or lacks an exp
// claim.
func JWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0).Add(-5 * time.Minute), true
}

// LoadToken reads and decodes a token from path.
func LoadToken(path string) (*Token, error) {
	data, err := os.ReadFile(path) //nolint:gosec // proxy-internal path under cache dir
	if err != nil {
		return nil, err
	}
	var tok Token
	if err := json.Unmarshal(data, &tok); err != nil {
		return nil, fmt.Errorf("decode SSO token %q: %w", path, err)
	}
	return &tok, nil
}

// SaveToken writes tok to path with mode 0600.
func SaveToken(path string, tok *Token) error {
	b, err := json.MarshalIndent(tok, "", "  ") //nolint:gosec // token file is intentionally a serialised credential
	if err != nil {
		return fmt.Errorf("encode SSO token: %w", err)
	}
	return paths.WriteSecret(path, b)
}

// TokenPath returns the conventional path for a named ibmbob backend token
// file under the user's cache directory.
func TokenPath(backendName string) (string, error) {
	cacheDir, err := paths.CacheDir()
	if err != nil {
		return "", err
	}
	return cacheDir + "/ibmbob_" + backendName + "_token.json", nil
}

// DoRefresh calls POST /authn/v1/auth/refresh and returns the new Token.
func DoRefresh(ctx context.Context, client *http.Client, ssoAuthBase, userAgent, refreshToken string, now func() time.Time) (*Token, error) {
	payload, err := json.Marshal(map[string]string{"refresh_token": refreshToken})
	if err != nil {
		return nil, fmt.Errorf("marshal refresh body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		ssoAuthBase+"/authn/v1/auth/refresh",
		bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("refresh request: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("refresh request: nil response")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read refresh response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("refresh HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var raw bobTokenResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode refresh response: %w", err)
	}
	return TokenFromResponse(raw, now())
}

// ExchangeCode POSTs {"code": code} to /authn/v1/auth/token and returns the
// resulting Token.
func ExchangeCode(ctx context.Context, client *http.Client, ssoAuthBase, userAgent, code string, now func() time.Time) (*Token, error) {
	payload, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return nil, fmt.Errorf("marshal code body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		ssoAuthBase+"/authn/v1/auth/token",
		bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("token request: nil response")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("token HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var raw bobTokenResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	return TokenFromResponse(raw, now())
}

// CallbackServer holds the state for the local OAuth redirect listener.
type CallbackServer struct {
	CallbackURI string
	State       string
	CodeCh      <-chan string
	close       func()
}

// Close shuts down the callback server.
func (cs *CallbackServer) Close() { cs.close() }

// StartCallbackServer binds a random local TCP port, registers a callback
// handler, and returns a CallbackServer ready to receive the OAuth redirect.
func StartCallbackServer(ctx context.Context) (*CallbackServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("bind callback listener: %w", err)
	}

	stateBytes := make([]byte, 16)
	if _, err := rand.Read(stateBytes); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("generate state nonce: %w", err)
	}
	state := hex.EncodeToString(stateBytes)

	codeCh := make(chan string, 1)
	callbackURI := "http://" + ln.Addr().String() + "/callback"

	mux := http.NewServeMux()
	srv := &http.Server{Handler: mux} //nolint:gosec // local callback only, no timeout needed
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "Authentication successful. You may close this tab.")
		select {
		case codeCh <- code:
		default:
		}
	})

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	closeFunc := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}

	select {
	case serveErr := <-errCh:
		closeFunc()
		if serveErr != nil {
			return nil, serveErr
		}
		return nil, fmt.Errorf("callback server exited unexpectedly")
	case <-ctx.Done():
		closeFunc()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("context cancelled before callback server started")
	default:
	}

	return &CallbackServer{
		CallbackURI: callbackURI,
		State:       state,
		CodeCh:      codeCh,
		close:       closeFunc,
	}, nil
}

// DefaultLoginURL is the login page used when the api_base host is not in
// the loginURLForHost map.
const DefaultLoginURL = "https://bob.ibm.com/login"

var loginURLForHost = map[string]string{
	"api.dev.bob.ibm.com":     "https://public-dev.bob.ibm.com/login",
	"api.qa-test.bob.ibm.com": "https://qa.bob.ibm.com/login",
	"api.us-east.bob.ibm.com": DefaultLoginURL,
}

// ResolveLoginURL returns the browser-facing IBM Bob login page for the given
// api_base URL. The explicit ssoLoginBase override wins; then the per-host
// map is consulted; finally DefaultLoginURL is returned.
func ResolveLoginURL(apiBase, ssoLoginBase string) string {
	if ssoLoginBase != "" {
		return ssoLoginBase
	}
	if u, err := url.Parse(apiBase); err == nil && u.Host != "" {
		if mapped, ok := loginURLForHost[u.Host]; ok {
			return mapped
		}
	}
	return DefaultLoginURL
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
