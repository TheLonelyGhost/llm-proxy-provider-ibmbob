// Command llm-proxy-provider-ibmbob is the IBM Bob provider sidecar for
// llm-proxy.
//
// In sidecar mode (no --tool flag) it reads its assigned port from the
// LLM_PROXY_PLUGIN_PORT environment variable (or --port), binds an HTTP
// server on 127.0.0.1:<port>, and serves the OpenAI-compatible surface plus
// management endpoints (/healthz, /management/reload).
//
// In tooling mode (--tool <name>) it runs a provider-specific subcommand
// without starting the HTTP server:
//
//	llm-proxy-provider-ibmbob --tool extract [path]
//	llm-proxy-provider-ibmbob --tool login [flags]
//	llm-proxy-provider-ibmbob --tool logout
//	llm-proxy-provider-ibmbob --tool list-models
//
// Configuration is read first from the LLM_PROXY_BACKEND_CONFIG JSON object
// set by llm-proxy before exec-ing the plugin, then overridden by the
// IBMBOB_* environment variables below (for local / ad-hoc use without a
// running proxy):
//
//	LLM_PROXY_BACKEND_CONFIG   JSON object with all backend attributes
//	                           (set by llm-proxy; env() refs already resolved)
//	IBMBOB_NAME          backend routing prefix (default: "bob")
//	IBMBOB_API_KEY       static IBM Bob API key (omit for SSO mode)
//	IBMBOB_HMAC_SECRET   BUILD_TIME_HMAC_SECRET for request signing
//	IBMBOB_API_BASE      upstream host override
//	IBMBOB_INSTANCE_ID   pin the IBM Bob instance id
//	IBMBOB_TEAM_ID       pin the IBM Bob team id
//	IBMBOB_USER_AGENT    User-Agent header (default: Bob-Shell/2.0.0)
//	IBMBOB_MODELS        comma-separated allow-list of model ids
//	IBMBOB_TOKEN_PATH    on-disk token file path for SSO mode
//	IBMBOB_SSO_AUTH_BASE SSO token endpoint origin override
//	IBMBOB_SSO_LOGIN_BASE browser-facing login page URL override
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// Version is overridden via -ldflags at build time.
var Version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	// Parse --tool <name> from argv before loading cobra, so tooling mode
	// never requires the HTTP port to be set.
	toolName, toolArgs := parseToolFlag(os.Args[1:])
	if toolName != "" {
		cfg := configFromEnv()
		return tool.RunTool(context.Background(), os.Stdout, os.Stderr, cfg, toolName, toolArgs)
	}

	// Sidecar mode: resolve listening port.
	port, err := resolvePort()
	if err != nil {
		return err
	}

	cfg := configFromEnv()
	if cfg == nil {
		return fmt.Errorf("no configuration: set IBMBOB_API_KEY or IBMBOB_HMAC_SECRET")
	}

	logger := slog.Default()
	s, err := server.New(*cfg, logger)
	if err != nil {
		return fmt.Errorf("init provider: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr := "127.0.0.1:" + strconv.Itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	logger.Info("llm-proxy-provider-ibmbob starting",
		"version", Version,
		"addr", ln.Addr().String(),
		"backend", cfg.Name,
	)
	return s.Serve(ctx, ln)
}

// parseToolFlag scans argv for --tool <name> and returns (toolName, remainingArgs).
// If no --tool flag is found both returns are empty/nil.
func parseToolFlag(argv []string) (string, []string) {
	for i, arg := range argv {
		if arg == "--tool" && i+1 < len(argv) {
			return argv[i+1], argv[i+2:]
		}
		if strings.HasPrefix(arg, "--tool=") {
			return strings.TrimPrefix(arg, "--tool="), argv[i+1:]
		}
	}
	return "", nil
}

// resolvePort returns the integer port from LLM_PROXY_PLUGIN_PORT env or
// falls back to 9001.
func resolvePort() (int, error) {
	if v := os.Getenv("LLM_PROXY_PLUGIN_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p <= 0 {
			return 0, fmt.Errorf("invalid LLM_PROXY_PLUGIN_PORT %q", v)
		}
		return p, nil
	}
	return 9001, nil
}

// backendConfigJSON is the shape of LLM_PROXY_BACKEND_CONFIG. llm-proxy
// serialises every backend block attribute (with env() refs already
// resolved) into this JSON object before exec-ing the plugin binary.
type backendConfigJSON struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	APIKey       string   `json:"api_key"`
	HMACSecret   string   `json:"hmac_secret"`
	APIBase      string   `json:"api_base"`
	InstanceID   string   `json:"instance_id"`
	TeamID       string   `json:"team_id"`
	UserAgent    string   `json:"user_agent"`
	Models       []string `json:"models"`
	TokenPath    string   `json:"token_path"`
	SSOAuthBase  string   `json:"sso_auth_base"`
	SSOLoginBase string   `json:"sso_login_base"`
}

// configFromEnv builds a server.Config, merging values from the
// LLM_PROXY_BACKEND_CONFIG JSON object (set by llm-proxy before exec-ing the
// plugin) with IBMBOB_* environment variable overrides. IBMBOB_* values win
// when non-empty so that operators can override a single attribute without
// re-specifying the whole config.
//
// Returns nil when no meaningful credentials are present.
func configFromEnv() *server.Config {
	// --- Base: parse LLM_PROXY_BACKEND_CONFIG if present ---
	var bc backendConfigJSON
	if raw := os.Getenv("LLM_PROXY_BACKEND_CONFIG"); raw != "" {
		// Best-effort: ignore decode errors (malformed JSON falls back to
		// IBMBOB_* vars only).
		_ = json.Unmarshal([]byte(raw), &bc)
	}

	// --- Override with IBMBOB_* vars (non-empty wins) ---
	apiKey := bc.APIKey
	if v := os.Getenv("IBMBOB_API_KEY"); v != "" {
		apiKey = v
	}
	hmacSecret := bc.HMACSecret
	if v := os.Getenv("IBMBOB_HMAC_SECRET"); v != "" {
		hmacSecret = v
	}

	if apiKey == "" && hmacSecret == "" {
		return nil
	}

	name := bc.Name
	if v := os.Getenv("IBMBOB_NAME"); v != "" {
		name = v
	}
	if name == "" {
		name = "bob"
	}

	apiBase := bc.APIBase
	if v := os.Getenv("IBMBOB_API_BASE"); v != "" {
		apiBase = v
	}
	instanceID := bc.InstanceID
	if v := os.Getenv("IBMBOB_INSTANCE_ID"); v != "" {
		instanceID = v
	}
	teamID := bc.TeamID
	if v := os.Getenv("IBMBOB_TEAM_ID"); v != "" {
		teamID = v
	}
	userAgent := bc.UserAgent
	if v := os.Getenv("IBMBOB_USER_AGENT"); v != "" {
		userAgent = v
	}
	ssoAuthBase := bc.SSOAuthBase
	if v := os.Getenv("IBMBOB_SSO_AUTH_BASE"); v != "" {
		ssoAuthBase = v
	}
	ssoLoginBase := bc.SSOLoginBase
	if v := os.Getenv("IBMBOB_SSO_LOGIN_BASE"); v != "" {
		ssoLoginBase = v
	}

	// Models: IBMBOB_MODELS (CSV) overrides the JSON array.
	var models []string
	if m := os.Getenv("IBMBOB_MODELS"); m != "" {
		for _, id := range strings.Split(m, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				models = append(models, id)
			}
		}
	} else {
		models = bc.Models
	}

	// Token path: explicit env > backend config > derived default (SSO mode).
	tokenPath := bc.TokenPath
	if v := os.Getenv("IBMBOB_TOKEN_PATH"); v != "" {
		tokenPath = v
	}
	if tokenPath == "" && apiKey == "" {
		// SSO mode: derive the default token path from the backend name.
		if p, err := sso.TokenPath(name); err == nil {
			tokenPath = p
		}
	}

	return &server.Config{
		Name:         name,
		APIKey:       apiKey,
		HMACSecret:   hmacSecret,
		APIBase:      apiBase,
		InstanceID:   instanceID,
		TeamID:       teamID,
		UserAgent:    userAgent,
		SSOAuthBase:  ssoAuthBase,
		SSOLoginBase: ssoLoginBase,
		TokenPath:    tokenPath,
		Models:       models,
	}
}
