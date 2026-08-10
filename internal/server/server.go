// Package server implements the IBM Bob sidecar HTTP server.
//
// It exposes the OpenAI-compatible surface (/v1/chat/completions,
// /v1/completions, /v1/embeddings, /v1/responses, /v1/models) plus the
// management endpoints (/healthz, /management/reload) required by the
// llm-proxy plugin protocol.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/auth"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/signing"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// Default constants mirroring the compiled-in provider.
const (
	DefaultUserAgent   = "bob-shell/2.0.0"
	DefaultTimeout     = 300 * time.Second
	DefaultMaxRetries  = 6
	DefaultRetryDelay  = time.Second
	DefaultIdentityTTL = 30 * time.Minute

	chatPath       = "/inference/v1/chat/completions"
	embeddingsPath = "/embeddings"
	profilePath    = "/admin/v1/profile"
	modelsPath     = "/inference/v1/model/info"
)

// transientBodyMarkers reproduces the reference _RETRY_BODY_MARKERS list.
var transientBodyMarkers = []string{
	"Error getting user_id from apikey",
	"All connection attempts failed",
}

// Config is the complete configuration for the sidecar HTTP server.
type Config struct {
	// Name is the backend routing prefix (HCL block label).
	Name string
	// APIKey is the optional static IBM Bob API key. Empty → SSO mode.
	APIKey string
	// HMACSecret is the optional AES-recovered BUILD_TIME_HMAC_SECRET for
	// request signing. When non-empty, HMAC signatures are attached to
	// outbound requests; when empty, requests are sent unsigned.
	HMACSecret string
	// APIBase overrides the upstream host selection.
	APIBase string
	// InstanceID pins the IBM Bob instance id (optional).
	InstanceID string
	// TeamID pins the IBM Bob team id (optional).
	TeamID string
	// UserAgent sent upstream. Defaults to DefaultUserAgent ("Bob-Shell/2.0.0").
	UserAgent string
	// RequestTimeout is the per-request HTTP timeout string (e.g. "300s").
	RequestTimeout string
	// MaxRetries is the maximum number of retry attempts.
	MaxRetries int
	// RetryDelay is the initial retry backoff as a duration string.
	RetryDelay string
	// SSOAuthBase overrides the SSO token endpoint origin.
	SSOAuthBase string
	// SSOLoginBase overrides the browser-facing login page URL.
	SSOLoginBase string
	// TokenPath is the on-disk path for the SSO token JSON file.
	TokenPath string
	// Models is the allow-listed model ids. If empty all models are allowed.
	Models []string
	// LogBodies enables DEBUG-level body logging.
	LogBodies bool
}

// Server is the IBM Bob sidecar HTTP server.
type Server struct {
	cfg            Config
	logger         *slog.Logger
	upstreamClient *http.Client

	keyKind     auth.KeyKind
	baseURL     string
	hmacSecret  []byte
	maxRetries  int
	retryDelay  time.Duration
	allowedSet  map[string]struct{} // nil = all allowed
	ssoAuthBase string
	loginURL    string

	identityMu      sync.Mutex
	identity        Identity
	identityFetched time.Time
	identityTTL     time.Duration

	ssoMu     sync.Mutex
	ssoCached *sso.Token

	now func() time.Time
}

// Identity holds the resolved (instance, team) pair.
type Identity struct {
	InstanceID string
	TeamID     string
}

// Resolved reports whether both halves are populated.
func (i Identity) Resolved() bool { return i.InstanceID != "" && i.TeamID != "" }

// New constructs a Server from Config. The provided logger may be nil
// (defaults to slog.Default()).
func New(cfg Config, logger *slog.Logger) (*Server, error) {
	if cfg.Name == "" {
		return nil, fmt.Errorf("server.New: Name is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	// Apply defaults.
	if cfg.UserAgent == "" {
		cfg.UserAgent = DefaultUserAgent
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = DefaultMaxRetries
	}

	// Key classification and routing.
	var kind auth.KeyKind
	var baseURL string
	var err error
	if cfg.APIKey != "" {
		kind, err = auth.ClassifyKey(cfg.APIKey)
		if err != nil {
			return nil, fmt.Errorf("ibmbob backend %q: %w", cfg.Name, err)
		}
		baseURL = auth.BaseURLFor(kind, cfg.APIBase)
	} else {
		kind = auth.KeyKindJWT
		if cfg.APIBase != "" {
			baseURL = strings.TrimRight(cfg.APIBase, "/")
		} else {
			baseURL = auth.DefaultBackendURL
		}
	}

	// HTTP client.
	timeout := DefaultTimeout
	if cfg.RequestTimeout != "" {
		d, err := time.ParseDuration(cfg.RequestTimeout)
		if err != nil {
			return nil, fmt.Errorf("parse request_timeout %q: %w", cfg.RequestTimeout, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("request_timeout must be positive, got %s", d)
		}
		timeout = d
	}
	retryDelay := DefaultRetryDelay
	if cfg.RetryDelay != "" {
		d, err := time.ParseDuration(cfg.RetryDelay)
		if err != nil {
			return nil, fmt.Errorf("parse retry_delay %q: %w", cfg.RetryDelay, err)
		}
		if d < 0 {
			return nil, fmt.Errorf("retry_delay must be non-negative, got %s", d)
		}
		retryDelay = d
	}

	// SSO auth base.
	ssoAuthBase := cfg.SSOAuthBase
	if ssoAuthBase == "" {
		if u, err2 := url.Parse(baseURL); err2 == nil && u.Host != "" {
			ssoAuthBase = u.Scheme + "://" + u.Host
		} else {
			ssoAuthBase = auth.DefaultBackendURL
		}
	}
	loginURL := sso.ResolveLoginURL(baseURL, cfg.SSOLoginBase)

	// Allow-list.
	var allowedSet map[string]struct{}
	if len(cfg.Models) > 0 {
		allowedSet = make(map[string]struct{}, len(cfg.Models))
		for _, m := range cfg.Models {
			allowedSet[m] = struct{}{}
		}
	}

	// Pre-load SSO token.
	var ssoCached *sso.Token
	if cfg.TokenPath != "" && cfg.APIKey == "" {
		if tok, err2 := sso.LoadToken(cfg.TokenPath); err2 == nil {
			ssoCached = tok
		}
	}

	s := &Server{
		cfg:            cfg,
		logger:         logger,
		upstreamClient: &http.Client{Timeout: timeout},
		keyKind:        kind,
		baseURL:        baseURL,
		hmacSecret:     []byte(cfg.HMACSecret),
		maxRetries:     cfg.MaxRetries,
		retryDelay:     retryDelay,
		allowedSet:     allowedSet,
		ssoAuthBase:    ssoAuthBase,
		loginURL:       loginURL,
		identity: Identity{
			InstanceID: cfg.InstanceID,
			TeamID:     cfg.TeamID,
		},
		identityTTL: DefaultIdentityTTL,
		ssoCached:   ssoCached,
		now:         time.Now,
	}
	return s, nil
}

// ListModels queries the upstream IBM Bob model catalogue and returns the
// full list of available model IDs. It is intentionally not filtered by
// the operator's allow-list so that callers (e.g. the list-models tool)
// can use it for model discovery.
func (s *Server) ListModels(ctx context.Context) ([]string, error) {
	entries, err := s.listModels(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = e.ID
	}
	return ids, nil
}

// Handler returns an http.Handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/management/reload", s.handleReload)
	mux.HandleFunc("/v1/models", s.handleModels)
	mux.HandleFunc("/v1/chat/completions", s.handleChat)
	mux.HandleFunc("/v1/completions", s.handleCompletions)
	mux.HandleFunc("/v1/embeddings", s.handleEmbeddings)
	mux.HandleFunc("/v1/responses", s.handleResponses)
	mux.HandleFunc("/v1/usage/budget", s.handleBudget)
	return mux
}

// LoginURL returns the browser-facing IBM Bob login page URL.
func (s *Server) LoginURL() string { return s.loginURL }

// SSOAuthBase returns the SSO token endpoint origin.
func (s *Server) SSOAuthBase() string { return s.ssoAuthBase }

// CurrentAccessToken returns the in-memory SSO access token, or "".
func (s *Server) CurrentAccessToken() string {
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	if s.ssoCached != nil {
		return s.ssoCached.AccessToken
	}
	return ""
}

// SetCachedSSO directly sets the in-memory SSO token cache (used by tests
// and the login tooling command).
func (s *Server) SetCachedSSO(tok *sso.Token) {
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	s.ssoCached = tok
}

// Reload clears the in-memory SSO credential cache.
func (s *Server) Reload() {
	s.ssoMu.Lock()
	s.ssoCached = nil
	s.ssoMu.Unlock()
	s.logger.Info("ibmbob: SSO token cache cleared (reload)", "backend", s.cfg.Name)
}

// --- management endpoints ---

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.Reload()
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "reloaded\n")
}

// --- model listing ---

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	models, err := s.listModels(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   models,
	})
}

type modelEntry struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	OwnedBy string `json:"owned_by"`
}

func (s *Server) listModels(ctx context.Context) ([]modelEntry, error) {
	// If an explicit allow-list is configured, return it directly without
	// hitting the upstream catalogue.
	if len(s.allowedSet) > 0 {
		out := make([]modelEntry, 0, len(s.allowedSet))
		for id := range s.allowedSet {
			out = append(out, modelEntry{ID: id, Object: "model", OwnedBy: s.cfg.Name})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out, nil
	}
	// Otherwise query upstream.
	if err := s.ensureIdentity(ctx); err != nil {
		return nil, err
	}
	resp, err := s.fetchModels(ctx, modelsPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("ibmbob list models: upstream returned HTTP %d: %s",
			resp.StatusCode, truncate(strings.TrimSpace(string(body)), 200))
	}
	var parsed struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode models: %w", err)
	}
	out := make([]modelEntry, 0, len(parsed.Data))
	for _, raw := range parsed.Data {
		var m struct {
			ID        string `json:"id"`
			ModelName string `json:"model_name"`
			OwnedBy   string `json:"owned_by"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			continue
		}
		id := m.ModelName
		if id == "" {
			id = m.ID
		}
		if id == "" {
			continue
		}
		out = append(out, modelEntry{ID: id, Object: "model", OwnedBy: m.OwnedBy})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Server) fetchModels(ctx context.Context, path string) (*http.Response, error) {
	target, pathAndQuery, err := s.buildURL(path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build models request: %w", err)
	}
	s.setHeaders(req, pathAndQuery, nil)
	req.Header.Del("Content-Type")
	resp, err := s.upstreamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ibmbob list models: %w", err)
	}
	if resp == nil {
		return nil, fmt.Errorf("ibmbob list models: nil response")
	}
	return resp, nil
}

// --- inference endpoints ---

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	s.proxyInference(w, r, func(model string) bool { return s.allowed(model) }, chatPath)
}

func (s *Server) handleCompletions(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, `{"error":{"message":"legacy /v1/completions is not supported; use /v1/chat/completions","type":"invalid_request_error","code":"unsupported"}}`, http.StatusNotImplemented)
}

func (s *Server) handleEmbeddings(w http.ResponseWriter, r *http.Request) {
	s.proxyInference(w, r, func(model string) bool { return s.allowed(model) }, embeddingsPath)
}

func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
	// Read the body to extract the model field.
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	_ = r.Body.Close()

	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req)
	if !s.allowed(req.Model) {
		http.Error(w, fmt.Sprintf(`{"error":{"message":"model %q not in allow-list","type":"invalid_request_error"}}`, req.Model), http.StatusForbidden)
		return
	}
	if err := s.ensureSSO(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if err := s.ensureIdentity(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Translate Responses body → chat-completions body.
	chatBody, stream, err := responsesToChat(body)
	if err != nil {
		http.Error(w, fmt.Sprintf("translate request: %v", err), http.StatusBadRequest)
		return
	}
	path := chatPath
	upstream, err := s.doForward(r.Context(), http.MethodPost, path, chatBody, stream)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = upstream.Body.Close() }()
	// Pass through upstream response (the host proxy handles shim translation
	// if needed; for now we forward raw chat-completions to the caller).
	for k, vs := range upstream.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(upstream.StatusCode)
	_, _ = io.Copy(w, upstream.Body)
}

// proxyInference reads the request body, checks the allow-list, and forwards.
func (s *Server) proxyInference(w http.ResponseWriter, r *http.Request, allowed func(string) bool, upstreamPath string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	_ = r.Body.Close()

	var req struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &req)
	if !allowed(req.Model) {
		http.Error(w, fmt.Sprintf(`{"error":{"message":"model %q not in allow-list","type":"invalid_request_error"}}`, req.Model), http.StatusForbidden)
		return
	}
	if err := s.ensureSSO(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if err := s.ensureIdentity(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	var stream bool
	var reqBody struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &reqBody)
	stream = reqBody.Stream

	resp, err := s.doForward(r.Context(), http.MethodPost, upstreamPath, body, stream)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// allowed reports whether model is in the allow-list (or no list is set).
func (s *Server) allowed(model string) bool {
	if s.allowedSet == nil {
		return true
	}
	_, ok := s.allowedSet[model]
	return ok
}

// --- identity ---

func (s *Server) ensureIdentity(ctx context.Context) error {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	if s.identity.Resolved() && s.now().Sub(s.identityFetched) < s.identityTTL {
		return nil
	}
	if s.cfg.InstanceID != "" && s.cfg.TeamID != "" {
		s.identity = Identity{InstanceID: s.cfg.InstanceID, TeamID: s.cfg.TeamID}
		s.identityFetched = s.now()
		return nil
	}
	resolved, err := s.fetchIdentity(ctx)
	if err != nil {
		return err
	}
	if s.cfg.InstanceID != "" {
		resolved.InstanceID = s.cfg.InstanceID
	}
	if s.cfg.TeamID != "" {
		resolved.TeamID = s.cfg.TeamID
	}
	s.identity = resolved
	s.identityFetched = s.now()
	return nil
}

func (s *Server) currentIdentity() Identity {
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	return s.identity
}

var errProfileFetch = errors.New("profile fetch failed")

func (s *Server) fetchIdentity(ctx context.Context) (Identity, error) {
	target, pathAndQuery, err := s.buildURL(profilePath)
	if err != nil {
		return Identity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return Identity{}, fmt.Errorf("build profile request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", s.cfg.UserAgent)
	cred, kind := s.currentCredential()
	req.Header.Set("Authorization", auth.AuthorizationHeader(cred, kind))
	if len(s.hmacSecret) > 0 && auth.ShouldSignURL(target, s.baseURL) {
		sig := signing.SignRequest(http.MethodGet, pathAndQuery, nil, s.hmacSecret, s.now())
		req.Header.Set("x-request-timestamp", sig.Timestamp)
		req.Header.Set("x-request-signature", sig.Signature)
	}
	resp, err := s.upstreamClient.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", errProfileFetch, err)
	}
	if resp == nil {
		return Identity{}, fmt.Errorf("%w: nil response", errProfileFetch)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Identity{}, fmt.Errorf("read profile body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return Identity{}, fmt.Errorf("%w: HTTP %d: %s", errProfileFetch, resp.StatusCode, truncate(string(body), 200))
	}
	return pickIdentity(body, s.cfg.InstanceID, s.cfg.TeamID)
}

type rawInstance struct {
	InstanceID string    `json:"instance_id"`
	Teams      []rawTeam `json:"teams"`
}
type rawTeam struct {
	ID string `json:"id"`
}
type rawProfile struct {
	Instances []rawInstance `json:"instances"`
}

func pickIdentity(body []byte, requestedInstance, requestedTeam string) (Identity, error) {
	var profile rawProfile
	if err := json.Unmarshal(body, &profile); err != nil {
		return Identity{}, fmt.Errorf("%w: decode: %w", errProfileFetch, err)
	}
	if len(profile.Instances) == 0 {
		return Identity{InstanceID: requestedInstance, TeamID: requestedTeam}, nil
	}
	chosen := profile.Instances[0]
	if requestedInstance != "" {
		for _, inst := range profile.Instances {
			if inst.InstanceID == requestedInstance {
				chosen = inst
				break
			}
		}
	}
	id := Identity{InstanceID: chosen.InstanceID}
	if id.InstanceID == "" {
		id.InstanceID = requestedInstance
	}
	if len(chosen.Teams) > 0 {
		team := chosen.Teams[0]
		if requestedTeam != "" {
			for _, t := range chosen.Teams {
				if t.ID == requestedTeam {
					team = t
					break
				}
			}
		}
		id.TeamID = team.ID
	}
	if id.TeamID == "" {
		id.TeamID = requestedTeam
	}
	return id, nil
}

// --- SSO ---

// EnsureSSO loads and refreshes the SSO token if needed. It is a no-op in
// static API key mode. Exported for use by the budget tool command.
func (s *Server) EnsureSSO(ctx context.Context) error {
	return s.ensureSSO(ctx)
}

func (s *Server) ensureSSO(ctx context.Context) error {
	if s.cfg.TokenPath == "" {
		// Static api_key mode.
		return nil
	}
	s.ssoMu.Lock()
	defer s.ssoMu.Unlock()
	now := s.now()
	if s.ssoCached != nil && !s.ssoCached.Expired(now) {
		return nil
	}
	disk, err := sso.LoadToken(s.cfg.TokenPath)
	if err == nil && !disk.Expired(now) {
		s.ssoCached = disk
		return nil
	}
	refreshToken := ""
	if disk != nil {
		refreshToken = disk.RefreshToken
	}
	if s.ssoCached != nil && s.ssoCached.RefreshToken != "" {
		refreshToken = s.ssoCached.RefreshToken
	}
	if refreshToken != "" {
		tok, err := sso.DoRefresh(ctx, s.upstreamClient, s.ssoAuthBase, s.cfg.UserAgent, refreshToken, s.now)
		if err != nil {
			return fmt.Errorf("ibmbob SSO refresh: %w", err)
		}
		if err := sso.SaveToken(s.cfg.TokenPath, tok); err != nil {
			s.logger.Warn("ibmbob: failed to persist refreshed SSO token",
				"backend", s.cfg.Name, "err", err)
		}
		s.ssoCached = tok
		return nil
	}
	return sso.ErrExpired
}

func (s *Server) currentCredential() (string, auth.KeyKind) {
	s.ssoMu.Lock()
	ssoTok := s.ssoCached
	s.ssoMu.Unlock()
	if ssoTok != nil && ssoTok.AccessToken != "" {
		return ssoTok.AccessToken, auth.KeyKindJWT
	}
	return s.cfg.APIKey, s.keyKind
}

// --- HTTP forwarding ---

func (s *Server) doForward(ctx context.Context, method, path string, body []byte, stream bool) (*http.Response, error) {
	target, pathAndQuery, err := s.buildURL(path)
	if err != nil {
		return nil, err
	}
	var last *http.Response
	var lastErr error
	for attempt := 0; attempt < s.maxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		s.setHeaders(req, pathAndQuery, body)
		resp, err := s.upstreamClient.Do(req)
		if err != nil {
			lastErr = err
			if attempt == s.maxRetries-1 {
				return nil, fmt.Errorf("ibmbob request failed after %d attempts: %w", s.maxRetries, err)
			}
			if sleepErr := sleepCtx(ctx, backoff(attempt, s.retryDelay)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		if resp == nil {
			return nil, fmt.Errorf("ibmbob request: nil response")
		}
		if !shouldRetryResponse(resp, stream) {
			return resp, nil
		}
		if attempt == s.maxRetries-1 {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		last = resp
		if sleepErr := sleepCtx(ctx, backoff(attempt, s.retryDelay)); sleepErr != nil {
			return nil, sleepErr
		}
	}
	if last != nil {
		return &http.Response{StatusCode: last.StatusCode, Header: last.Header, Body: http.NoBody}, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("ibmbob: no attempts made (max_retries=%d)", s.maxRetries)
}

func (s *Server) setHeaders(req *http.Request, pathAndQuery string, body []byte) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", s.cfg.UserAgent)

	cred, kind := s.currentCredential()
	req.Header.Set("Authorization", auth.AuthorizationHeader(cred, kind))

	id := s.currentIdentity()
	if id.InstanceID != "" {
		req.Header.Set("x-instance-id", id.InstanceID)
	}
	if id.TeamID != "" {
		req.Header.Set("x-team-id", id.TeamID)
	}
	if len(s.hmacSecret) > 0 && auth.ShouldSignURL(req.URL.String(), s.baseURL) {
		sig := signing.SignRequest(req.Method, pathAndQuery, body, s.hmacSecret, s.now())
		req.Header.Set("x-request-timestamp", sig.Timestamp)
		req.Header.Set("x-request-signature", sig.Signature)
	}
}

func (s *Server) buildURL(path string) (string, string, error) {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		parsed, err := url.Parse(path)
		if err != nil {
			return "", "", fmt.Errorf("parse path %q: %w", path, err)
		}
		return parsed.String(), pathWithQuery(parsed), nil
	}
	base, err := url.Parse(s.baseURL)
	if err != nil {
		return "", "", fmt.Errorf("parse base_url %q: %w", s.baseURL, err)
	}
	rel, err := url.Parse(path)
	if err != nil {
		return "", "", fmt.Errorf("parse path %q: %w", path, err)
	}
	full := base.ResolveReference(rel)
	return full.String(), pathWithQuery(full), nil
}

func pathWithQuery(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		return p + "?" + u.RawQuery
	}
	return p
}

func shouldRetryResponse(resp *http.Response, stream bool) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode < 400 {
		return false
	}
	if resp.StatusCode >= 500 || resp.StatusCode == 408 || resp.StatusCode == 429 {
		return true
	}
	if stream {
		return false
	}
	peeked, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return false
	}
	rest, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	peeked = append(peeked, rest...)
	resp.Body = io.NopCloser(bytes.NewReader(peeked))
	hay := string(peeked)
	for _, marker := range transientBodyMarkers {
		if strings.Contains(hay, marker) {
			return true
		}
	}
	return false
}

func backoff(attempt int, base time.Duration) time.Duration {
	return base * (1 << attempt)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// responsesToChat performs a minimal Responses API → chat-completions body
// translation: extracts model, input, max_output_tokens, stream.
func responsesToChat(body []byte) ([]byte, bool, error) {
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, false, fmt.Errorf("decode responses body: %w", err)
	}
	chat := make(map[string]json.RawMessage)

	// Forward model.
	if v, ok := req["model"]; ok {
		chat["model"] = v
	}

	// stream.
	var stream bool
	if v, ok := req["stream"]; ok {
		chat["stream"] = v
		_ = json.Unmarshal(v, &stream)
	}

	// max_output_tokens → max_tokens.
	if v, ok := req["max_output_tokens"]; ok {
		chat["max_tokens"] = v
	}

	// input → messages.
	if v, ok := req["input"]; ok {
		// Try string input first.
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			msgs, _ := json.Marshal([]map[string]string{{"role": "user", "content": s}})
			chat["messages"] = msgs
		} else {
			// Array of messages.
			chat["messages"] = v
		}
	}

	// Forward all other recognised chat-completions fields.
	passthrough := map[string]struct{}{
		"temperature": {}, "top_p": {}, "n": {}, "stop": {},
		"presence_penalty": {}, "frequency_penalty": {}, "logit_bias": {},
		"user": {}, "tools": {}, "tool_choice": {},
	}
	for k, v := range req {
		if _, ok := passthrough[k]; ok {
			chat[k] = v
		}
	}

	out, err := json.Marshal(chat)
	return out, stream, err
}

// Serve binds on ln and runs the HTTP server until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler()} //nolint:gosec // sidecar server
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

// ListenAndServe binds to addr and runs the HTTP server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %q: %w", addr, err)
	}
	s.logger.Info("ibmbob plugin listening", "addr", ln.Addr().String())
	return s.Serve(ctx, ln)
}

// Port returns the string form of port for convenient logging.
func Port(p int) string { return strconv.Itoa(p) }
