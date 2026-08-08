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
//
// Configuration is read from environment variables using the same names as
// the llm-proxy HCL attributes:
//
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

// configFromEnv builds a server.Config from IBMBOB_* environment variables.
// Returns nil when no meaningful configuration is present.
func configFromEnv() *server.Config {
	apiKey := os.Getenv("IBMBOB_API_KEY")
	hmacSecret := os.Getenv("IBMBOB_HMAC_SECRET")
	if apiKey == "" && hmacSecret == "" {
		return nil
	}

	name := os.Getenv("IBMBOB_NAME")
	if name == "" {
		name = "bob"
	}

	var models []string
	if m := os.Getenv("IBMBOB_MODELS"); m != "" {
		for _, id := range strings.Split(m, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				models = append(models, id)
			}
		}
	}

	// Resolve the token path.
	tokenPath := os.Getenv("IBMBOB_TOKEN_PATH")
	if tokenPath == "" && apiKey == "" {
		// SSO mode: derive the default token path.
		if p, err := sso.TokenPath(name); err == nil {
			tokenPath = p
		}
	}

	return &server.Config{
		Name:         name,
		APIKey:       apiKey,
		HMACSecret:   hmacSecret,
		APIBase:      os.Getenv("IBMBOB_API_BASE"),
		InstanceID:   os.Getenv("IBMBOB_INSTANCE_ID"),
		TeamID:       os.Getenv("IBMBOB_TEAM_ID"),
		UserAgent:    os.Getenv("IBMBOB_USER_AGENT"),
		SSOAuthBase:  os.Getenv("IBMBOB_SSO_AUTH_BASE"),
		SSOLoginBase: os.Getenv("IBMBOB_SSO_LOGIN_BASE"),
		TokenPath:    tokenPath,
		Models:       models,
	}
}
