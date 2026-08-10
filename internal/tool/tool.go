// Package tool implements the tooling subcommands exposed by the plugin
// binary via --tool <name>. These mirror the CLI helpers that were previously
// compiled into llm-proxy as `llm-proxy ibm-bob login` and
// `llm-proxy ibm-bob extract`.
package tool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/extract"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/sso"
)

// NewRootCmd returns the root cobra command for tooling subcommands. The
// plugin binary routes here when invoked with --tool <name>.
//
// cfg is used by the login, logout, list-models, and budget subcommands to
// obtain SSO/auth settings; it may be nil, in which case those commands
// require explicit flags.
func NewRootCmd(out, errOut io.Writer, cfg *server.Config) *cobra.Command {
	root := &cobra.Command{
		Use:          "ibmbob-tool",
		SilenceUsage: true,
	}
	root.AddCommand(newExtractCmd(out, errOut))
	root.AddCommand(newLoginCmd(out, cfg))
	root.AddCommand(newLogoutCmd(out, cfg))
	root.AddCommand(newListModelsCmd(out, cfg))
	root.AddCommand(newBudgetCmd(out, cfg))
	return root
}

// --- extract ---

// newExtractCmd implements `--tool extract [path]`.
func newExtractCmd(out, errOut io.Writer) *cobra.Command {
	var (
		outputPath string
		envFormat  bool
	)
	cmd := &cobra.Command{
		Use:   "extract [path]",
		Short: "Extract the version and HMAC secret from an installed bob CLI",
		Long: "Locates the bob CLI (looked up on $PATH by default, or the " +
			"path passed as the only positional argument), decrypts the " +
			"BUILD_TIME_HMAC_SECRET embedded in its bundle, and prints both " +
			"the bob version and the secret as JSON.\n\n" +
			"Use --env to emit shell `export` statements suitable for sourcing.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := resolveBobPath(args)
			if err != nil {
				return err
			}
			secrets, err := extract.Extract(path)
			if err != nil {
				if !errors.Is(err, extract.ErrMarkerMissing) {
					return fmt.Errorf("extract from %q: %w", path, err)
				}
				// HMAC secret not embedded in this build; warn and continue with
				// version-only output.
				_, _ = fmt.Fprintf(errOut,
					"warning: HMAC secret not found in bob bundle %q\n"+
						"         Unsigned requests will be sent to the inference gateway.\n",
					path)
			}
			return writeExtractResult(out, outputPath, envFormat, secrets)
		},
	}
	cmd.Flags().StringVarP(&outputPath, "output", "o", "",
		"write the JSON to this path instead of stdout (mode 0600)")
	cmd.Flags().BoolVar(&envFormat, "env", false,
		"emit `export NAME=value` lines (BOB_VERSION, BOB_HMAC_SECRET) instead of JSON")
	return cmd
}

// resolveBobPath returns the operator-supplied path or, when none is given,
// the result of looking up "bob" on $PATH.
func resolveBobPath(args []string) (string, error) {
	if len(args) == 1 {
		return args[0], nil
	}
	path, err := exec.LookPath("bob")
	if err != nil {
		return "", fmt.Errorf("`bob` not found on $PATH; pass an explicit path as the positional argument")
	}
	return path, nil
}

func writeExtractResult(out io.Writer, outputPath string, env bool, s extract.Secrets) error {
	var payload []byte
	if env {
		payload = []byte(fmt.Sprintf(
			"export BOB_VERSION=%q\nexport BOB_HMAC_SECRET=%q\n",
			s.Version, s.BuildTimeHMACSecret,
		))
	} else {
		b, err := json.MarshalIndent(map[string]string{
			"version":                s.Version,
			"build_time_hmac_secret": s.BuildTimeHMACSecret,
		}, "", "  ")
		if err != nil {
			return fmt.Errorf("encode result: %w", err)
		}
		b = append(b, '\n')
		payload = b
	}
	if outputPath == "" {
		_, err := out.Write(payload)
		return err
	}
	if err := os.WriteFile(outputPath, payload, 0o600); err != nil {
		return fmt.Errorf("write %q: %w", outputPath, err)
	}
	fmt.Fprintf(out, "wrote %s (version=%s)\n", outputPath, s.Version) //nolint:errcheck
	return nil
}

// --- login ---

// newLoginCmd implements `--tool login`.
//
// It runs the IBM Bob browser Authorization Code flow: starts a local
// callback server, prints (or opens) the login URL, waits for the browser
// redirect, exchanges the one-time code for a token pair, and writes it to
// the user's cache directory with mode 0600.
func newLoginCmd(out io.Writer, cfg *server.Config) *cobra.Command {
	var (
		apiBase      string
		ssoAuthBase  string
		ssoLoginBase string
		tokenPath    string
		backendName  string
		openBrowser  bool
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with IBM Bob via browser SSO",
		Long: "Starts a local callback server, prints the IBM Bob SSO login URL\n" +
			"(or opens it in the default browser with --browser), waits for the\n" +
			"browser redirect, and exchanges the one-time code for a token pair\n" +
			"that is written to the user cache directory (mode 0600).\n\n" +
			"The running proxy picks up the new token on the next request or\n" +
			"immediately when it receives a management/reload POST.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Resolve effective settings: flags override cfg.
			effectiveAPIBase := apiBase
			if effectiveAPIBase == "" && cfg != nil {
				effectiveAPIBase = cfg.APIBase
			}
			effectiveSSOAuthBase := ssoAuthBase
			if effectiveSSOAuthBase == "" && cfg != nil {
				effectiveSSOAuthBase = cfg.SSOAuthBase
			}
			if effectiveSSOAuthBase == "" {
				if u, err := url.Parse(effectiveAPIBase); err == nil && u.Host != "" {
					effectiveSSOAuthBase = u.Scheme + "://" + u.Host
				}
			}
			effectiveSSOLoginBase := ssoLoginBase
			if effectiveSSOLoginBase == "" && cfg != nil {
				effectiveSSOLoginBase = cfg.SSOLoginBase
			}
			loginURL := sso.ResolveLoginURL(effectiveAPIBase, effectiveSSOLoginBase)

			effectiveTokenPath := tokenPath
			if effectiveTokenPath == "" && cfg != nil {
				effectiveTokenPath = cfg.TokenPath
			}
			if effectiveTokenPath == "" {
				name := backendName
				if name == "" && cfg != nil {
					name = cfg.Name
				}
				if name == "" {
					name = "bob"
				}
				p, err := sso.TokenPath(name)
				if err != nil {
					return fmt.Errorf("resolve token path: %w", err)
				}
				effectiveTokenPath = p
			}

			cs, err := sso.StartCallbackServer(cmd.Context())
			if err != nil {
				return fmt.Errorf("start callback server: %w", err)
			}
			defer cs.Close()

			fullLoginURL := loginURL + "?" + url.Values{
				"callback_uri": {cs.CallbackURI},
				"state":        {cs.State},
			}.Encode()

			if openBrowser {
				if berr := openBrowserURL(fullLoginURL); berr != nil {
					fmt.Fprintf(out, "Could not open browser (%v). Open this URL manually:\n\n  %s\n\n", berr, fullLoginURL) //nolint:errcheck
				}
			} else {
				fmt.Fprintf(out, "\nOpen this URL in your browser:\n\n  %s\n\nWaiting for authentication...\n", fullLoginURL) //nolint:errcheck
			}

			select {
			case code := <-cs.CodeCh:
				tok, err := sso.ExchangeCode(cmd.Context(), http.DefaultClient, effectiveSSOAuthBase, "", code, time.Now)
				if err != nil {
					return err
				}
				if err := sso.SaveToken(effectiveTokenPath, tok); err != nil {
					return fmt.Errorf("persist token: %w", err)
				}
				fmt.Fprintf(out, "Token saved to %s\n", effectiveTokenPath) //nolint:errcheck
				return nil
			case <-cmd.Context().Done():
				return cmd.Context().Err()
			}
		},
	}
	cmd.Flags().StringVar(&apiBase, "api-base", "", "IBM Bob API base URL")
	cmd.Flags().StringVar(&ssoAuthBase, "sso-auth-base", "", "IBM Bob SSO token endpoint origin")
	cmd.Flags().StringVar(&ssoLoginBase, "sso-login-base", "", "IBM Bob browser-facing login page URL")
	cmd.Flags().StringVar(&tokenPath, "token-path", "", "path to write the token file (default: <cache-dir>/ibmbob_<name>_token.json)")
	cmd.Flags().StringVar(&backendName, "name", "bob", "backend name (used to construct the default token path)")
	cmd.Flags().BoolVarP(&openBrowser, "browser", "b", false, "open the IBM Bob SSO URL in the default browser automatically")
	return cmd
}

// --- logout ---

// newLogoutCmd implements `--tool logout`.
//
// It removes the persisted SSO token file for the configured (or named)
// backend. If no token file exists the command exits 0 silently (idempotent).
func newLogoutCmd(out io.Writer, cfg *server.Config) *cobra.Command {
	var (
		tokenPath   string
		backendName string
	)
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Remove persisted IBM Bob SSO credentials",
		Long: "Removes the IBM Bob SSO token file written by the login tool.\n" +
			"Exits 0 if no credentials are found (idempotent).",
		RunE: func(cmd *cobra.Command, _ []string) error {
			effectiveTokenPath := tokenPath
			if effectiveTokenPath == "" && cfg != nil {
				effectiveTokenPath = cfg.TokenPath
			}
			if effectiveTokenPath == "" {
				name := backendName
				if name == "" && cfg != nil {
					name = cfg.Name
				}
				if name == "" {
					name = "bob"
				}
				p, err := sso.TokenPath(name)
				if err != nil {
					return fmt.Errorf("resolve token path: %w", err)
				}
				effectiveTokenPath = p
			}
			if err := os.Remove(effectiveTokenPath); err != nil {
				if os.IsNotExist(err) {
					// Idempotent: no credentials → exit 0.
					return nil
				}
				return fmt.Errorf("remove token file %q: %w", effectiveTokenPath, err)
			}
			fmt.Fprintf(out, "Logged out: removed %s\n", effectiveTokenPath) //nolint:errcheck
			return nil
		},
	}
	cmd.Flags().StringVar(&tokenPath, "token-path", "",
		"path of the token file to remove (default: <cache-dir>/ibmbob_<name>_token.json)")
	cmd.Flags().StringVar(&backendName, "name", "",
		"backend name used to locate the default token file (default: from config, or \"bob\")")
	return cmd
}

// --- list-models ---

// newListModelsCmd implements `--tool list-models`.
//
// It queries the upstream IBM Bob model catalogue using the plugin's
// configured credentials and prints one model ID per line to stdout.
// The output is intentionally NOT filtered by the operator's models
// allow-list; this is a discovery tool.
func newListModelsCmd(out io.Writer, cfg *server.Config) *cobra.Command {
	var (
		apiBase    string
		instanceID string
		teamID     string
	)
	cmd := &cobra.Command{
		Use:   "list-models",
		Short: "List IBM Bob models available to the configured credential",
		Long: "Queries the IBM Bob model catalogue using the stored credentials and\n" +
			"prints one model ID per line to stdout. The output is not filtered by\n" +
			"the operator's models allow-list; use this tool to discover model IDs\n" +
			"or to verify that credentials are working.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Build an effective config with overrides applied.
			effectiveCfg := server.Config{}
			if cfg != nil {
				effectiveCfg = *cfg
			}
			if apiBase != "" {
				effectiveCfg.APIBase = apiBase
			}
			if instanceID != "" {
				effectiveCfg.InstanceID = instanceID
			}
			if teamID != "" {
				effectiveCfg.TeamID = teamID
			}
			if effectiveCfg.Name == "" {
				effectiveCfg.Name = "bob"
			}
			// Disable the allow-list so we return the full upstream catalogue.
			effectiveCfg.Models = nil

			s, err := server.New(effectiveCfg, nil)
			if err != nil {
				return fmt.Errorf("init provider: %w", err)
			}

			// Ensure SSO token is loaded (no-op for API key mode).
			if err := s.EnsureSSO(cmd.Context()); err != nil {
				return fmt.Errorf("auth: %w", err)
			}

			models, err := s.ListModels(cmd.Context())
			if err != nil {
				return fmt.Errorf("list models: %w", err)
			}
			for _, m := range models {
				fmt.Fprintln(out, m) //nolint:errcheck
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&apiBase, "api-base", "", "IBM Bob API base URL")
	cmd.Flags().StringVar(&instanceID, "instance-id", "", "IBM Bob instance ID (overrides config)")
	cmd.Flags().StringVar(&teamID, "team-id", "", "IBM Bob team ID (overrides config)")
	return cmd
}

// --- budget ---

// writeBudgetError writes a server.BudgetErrorResponse JSON object to out.
// It never returns an error itself: the caller still returns the original
// error to signal a non-zero exit; this function only guarantees stdout
// stays valid JSON on every code path.
func writeBudgetError(out io.Writer, ferr error) {
	b, _ := json.MarshalIndent(server.BudgetErrorResponse{
		Object: "usage.budget",
		Error:  ferr.Error(),
	}, "", "  ")
	b = append(b, '\n')
	_, _ = out.Write(b)
}

// newBudgetCmd implements `--tool budget`.
//
// It fetches the current spend and budget limit from /admin/v1/profile using
// the same auth/signing logic as the sidecar and always prints JSON to
// stdout — including on error — so callers can reliably parse the output.
func newBudgetCmd(out io.Writer, cfg *server.Config) *cobra.Command {
	var (
		apiBase    string
		instanceID string
		teamID     string
	)
	cmd := &cobra.Command{
		Use:   "budget",
		Short: "Show current IBM Bob spend and budget limit",
		Long: "Fetches the current spend and budget limit from the IBM Bob profile\n" +
			"API (/admin/v1/profile) using the configured authentication and always\n" +
			"prints JSON to stdout (including on error).",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Resolve effective settings from flags then cfg.
			effectiveCfg := server.Config{}
			if cfg != nil {
				effectiveCfg = *cfg
			}
			if apiBase != "" {
				effectiveCfg.APIBase = apiBase
			}
			if instanceID != "" {
				effectiveCfg.InstanceID = instanceID
			}
			if teamID != "" {
				effectiveCfg.TeamID = teamID
			}
			if effectiveCfg.Name == "" {
				effectiveCfg.Name = "bob"
			}

			s, err := server.New(effectiveCfg, nil)
			if err != nil {
				writeBudgetError(out, err)
				return err
			}

			// Ensure SSO token is loaded (no-op for API key mode).
			if err := s.EnsureSSO(cmd.Context()); err != nil {
				writeBudgetError(out, err)
				return err
			}

			bud, err := s.FetchBudget(cmd.Context())
			if err != nil {
				writeBudgetError(out, err)
				return err
			}

			return writeBudgetJSON(out, bud)
		},
	}
	cmd.Flags().StringVar(&apiBase, "api-base", "", "IBM Bob API base URL")
	cmd.Flags().StringVar(&instanceID, "instance-id", "", "IBM Bob instance ID (overrides config)")
	cmd.Flags().StringVar(&teamID, "team-id", "", "IBM Bob team ID (overrides config)")
	return cmd
}

func writeBudgetJSON(out io.Writer, bud server.Budget) error {
	b, err := json.MarshalIndent(server.NewBudgetResponse(bud), "", "  ")
	if err != nil {
		writeBudgetError(out, err)
		return err
	}
	b = append(b, '\n')
	_, err = out.Write(b)
	return err
}

// openBrowserURL attempts to open url in the system default browser.
func openBrowserURL(rawURL string) error {
	var cmd *exec.Cmd
	switch {
	case commandExists("xdg-open"):
		cmd = exec.Command("xdg-open", rawURL) //nolint:gosec // operator-controlled URL for browser open
	case commandExists("open"):
		cmd = exec.Command("open", rawURL) //nolint:gosec // operator-controlled URL for browser open
	case commandExists("start"):
		cmd = exec.Command("cmd", "/c", "start", rawURL) //nolint:gosec // operator-controlled URL for browser open
	default:
		return fmt.Errorf("no browser-open command found")
	}
	return cmd.Start()
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// RunTool dispatches --tool <name> by building the tooling root command and
// executing args through it.
func RunTool(ctx context.Context, out, errOut io.Writer, cfg *server.Config, toolName string, args []string) error {
	root := NewRootCmd(out, errOut, cfg)
	root.SetArgs(append([]string{toolName}, args...))
	root.SetOut(out)
	root.SetErr(errOut)
	return root.ExecuteContext(ctx)
}
