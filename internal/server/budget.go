package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/auth"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/signing"
)

// budgetCurrency is the unit IBM Bob reports balances in.
const budgetCurrency = "bobcoins"

// Budget describes the current spend and remaining allowance for the
// configured IBM Bob team.
type Budget struct {
	Currency  string            `json:"currency,omitempty"`
	MaxBudget float64           `json:"max_budget"`
	Spend     float64           `json:"spend"`
	Remaining float64           `json:"remaining"`
	Unlimited bool              `json:"unlimited,omitempty"`
	Extras    map[string]string `json:"extras,omitempty"`
}

// ErrBudgetUnsupported is returned when the profile has no instances or no
// teams — i.e. the upstream has nothing to report.
var ErrBudgetUnsupported = errors.New("budget info not available for this configuration")

// budgetRawTeam carries the budget-relevant fields from
// /admin/v1/profile .instances[].teams[].
type budgetRawTeam struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	BudgetLimit float64 `json:"budget_limit"`
	Usage       float64 `json:"usage"`
}

type budgetRawInstance struct {
	InstanceID   string          `json:"instance_id"`
	InstanceName string          `json:"instance_name"`
	Teams        []budgetRawTeam `json:"teams"`
}

type budgetRawProfile struct {
	UserID    string              `json:"user_id"`
	Instances []budgetRawInstance `json:"instances"`
}

// FetchBudget performs a fresh GET /admin/v1/profile and returns the budget
// for the configured (or first) instance and team.
//
// No caching is applied — each call always fetches fresh data.
func (s *Server) FetchBudget(ctx context.Context) (Budget, error) {
	body, err := s.fetchProfileBodyForBudget(ctx)
	if err != nil {
		return Budget{}, err
	}
	return pickBudget(body, s.cfg.InstanceID, s.cfg.TeamID)
}

// fetchProfileBodyForBudget issues GET /admin/v1/profile with the full
// header/signing dance and returns the raw JSON body.
func (s *Server) fetchProfileBodyForBudget(ctx context.Context) ([]byte, error) {
	target, pathAndQuery, err := s.buildURL(profilePath)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build profile request: %w", err)
	}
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
	if len(s.hmacSecret) > 0 && auth.ShouldSignURL(target, s.baseURL) {
		sig := signing.SignRequest(http.MethodGet, pathAndQuery, nil, s.hmacSecret, s.now())
		req.Header.Set("x-request-timestamp", sig.Timestamp)
		req.Header.Set("x-request-signature", sig.Signature)
	}
	resp, err := s.upstreamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProfileFetch, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("%w: nil response", errProfileFetch)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read profile body: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%w: HTTP %d: %s", errProfileFetch, resp.StatusCode, truncate(string(body), 200))
	}
	return body, nil
}

// pickBudget decodes the raw /admin/v1/profile JSON and picks the budget for
// the requested instance and team (falling back to the first of each when not
// specified).
//
// A budget_limit of -1 is the upstream sentinel for "no ceiling"; it is
// normalised to MaxBudget=0, Unlimited=true.
func pickBudget(body []byte, requestedInstance, requestedTeam string) (Budget, error) {
	var profile budgetRawProfile
	if err := json.Unmarshal(body, &profile); err != nil {
		return Budget{}, fmt.Errorf("%w: decode: %w", errProfileFetch, err)
	}
	if len(profile.Instances) == 0 {
		return Budget{}, fmt.Errorf("%w: no instances on profile", ErrBudgetUnsupported)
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

	if len(chosen.Teams) == 0 {
		return Budget{}, fmt.Errorf("%w: instance %q has no teams", ErrBudgetUnsupported, chosen.InstanceID)
	}
	team := chosen.Teams[0]
	if requestedTeam != "" {
		for _, t := range chosen.Teams {
			if t.ID == requestedTeam {
				team = t
				break
			}
		}
	}

	bud := Budget{
		Currency:  budgetCurrency,
		MaxBudget: team.BudgetLimit,
		Spend:     team.Usage,
		Extras:    map[string]string{},
	}
	if team.BudgetLimit < 0 {
		bud.Unlimited = true
		bud.MaxBudget = 0
	}
	if bud.MaxBudget > 0 {
		bud.Remaining = bud.MaxBudget - bud.Spend
	}
	if profile.UserID != "" {
		bud.Extras["user_id"] = profile.UserID
	}
	if chosen.InstanceID != "" {
		bud.Extras["instance_id"] = chosen.InstanceID
	}
	if chosen.InstanceName != "" {
		bud.Extras["instance_name"] = chosen.InstanceName
	}
	if team.ID != "" {
		bud.Extras["team_id"] = team.ID
	}
	if team.Name != "" {
		bud.Extras["team_name"] = team.Name
	}
	if len(bud.Extras) == 0 {
		bud.Extras = nil
	}
	return bud, nil
}

// BudgetResponse is the canonical JSON schema for budget output, used by
// both the GET /v1/usage/budget HTTP endpoint and the `budget` tool command.
// The "object" field is always "usage.budget".
type BudgetResponse struct {
	Object    string            `json:"object"`
	Currency  string            `json:"currency,omitempty"`
	MaxBudget float64           `json:"max_budget"`
	Spend     float64           `json:"spend"`
	Remaining float64           `json:"remaining"`
	Unlimited bool              `json:"unlimited,omitempty"`
	Extras    map[string]string `json:"extras,omitempty"`
}

// BudgetErrorResponse is the canonical JSON schema emitted on error by the
// `budget` tool command so that stdout is always parseable JSON.
type BudgetErrorResponse struct {
	Object string `json:"object"`
	Error  string `json:"error"`
}

// NewBudgetResponse converts the internal Budget value into the exported
// BudgetResponse wire type.
func NewBudgetResponse(bud Budget) BudgetResponse {
	return BudgetResponse{
		Object:    "usage.budget",
		Currency:  bud.Currency,
		MaxBudget: bud.MaxBudget,
		Spend:     bud.Spend,
		Remaining: bud.Remaining,
		Unlimited: bud.Unlimited,
		Extras:    bud.Extras,
	}
}

// handleBudget serves GET /v1/usage/budget.
//
// It returns a JSON object with an "object" discriminator field, styled
// after other OpenAI endpoints.
//
// Status codes:
//
//	200  budget fetched successfully
//	501  the upstream profile has no instances/teams to report
//	502  upstream failure
func (s *Server) handleBudget(w http.ResponseWriter, r *http.Request) {
	if err := s.ensureSSO(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if err := s.ensureIdentity(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	bud, err := s.FetchBudget(r.Context())
	if err != nil {
		switch {
		case errors.Is(err, ErrBudgetUnsupported):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotImplemented)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]string{
					"message": err.Error(),
					"type":    "not_implemented",
					"code":    "unsupported",
				},
			})
		default:
			http.Error(w, fmt.Sprintf("budget fetch failed: %v", err), http.StatusBadGateway)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(NewBudgetResponse(bud))
}
