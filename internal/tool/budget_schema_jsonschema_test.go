package tool_test

// budget_schema_jsonschema_test.go validates that every output path of the
// budget tool produces JSON that passes the schema at assets/budget.schema.json.
//
// Unlike budget_schema_test.go (which encodes the rules by hand), this file
// loads and compiles the real schema file and uses the
// github.com/santhosh-tekuri/jsonschema/v6 library to validate the output.
// That keeps the test authoritative: if the schema changes, the test
// automatically reflects the new constraints.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/tool"
)

// budgetSchema is compiled once for the whole test file.
var budgetSchema *jsonschema.Schema

func init() {
	// Resolve the schema path relative to this source file so the test works
	// from any working directory.
	_, thisFile, _, _ := runtime.Caller(0)
	// thisFile is .../internal/tool/budget_schema_jsonschema_test.go
	// The schema lives at <module-root>/assets/budget.schema.json.
	root := filepath.Join(filepath.Dir(thisFile), "..", "..")
	schemaPath := filepath.Join(root, "assets", "budget.schema.json")

	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		panic("cannot read budget.schema.json: " + err.Error())
	}

	// Parse the schema document into an any value so we can register it with
	// the compiler without needing a reachable $id URL.
	var schemaDoc any
	if err := json.Unmarshal(raw, &schemaDoc); err != nil {
		panic("cannot parse budget.schema.json: " + err.Error())
	}

	c := jsonschema.NewCompiler()
	const schemaURL = "file:///budget.schema.json"
	if err := c.AddResource(schemaURL, schemaDoc); err != nil {
		panic("cannot add budget.schema.json resource: " + err.Error())
	}
	budgetSchema, err = c.Compile(schemaURL)
	if err != nil {
		panic("cannot compile budget.schema.json: " + err.Error())
	}
}

// assertValidBudgetSchema unmarshals buf and validates it against the
// compiled budget.schema.json, failing the test on any violation.
func assertValidBudgetSchema(t *testing.T, buf *bytes.Buffer) {
	t.Helper()

	var doc any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nraw output: %s", err, buf.String())
	}

	if err := budgetSchema.Validate(doc); err != nil {
		t.Errorf("budget output does not conform to budget.schema.json:\n%v\nraw output: %s",
			err, buf.String())
	}
}

// newBudgetSchemaUpstream builds a fake upstream httptest.Server whose
// /admin/v1/profile handler returns profileBody (200) or 500 when empty.
func newBudgetSchemaUpstream(profileBody string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/v1/profile", func(w http.ResponseWriter, _ *http.Request) {
		if profileBody == "" {
			http.Error(w, "upstream error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, profileBody) //nolint:errcheck
	})
	return httptest.NewServer(mux)
}

// TestBudgetTool_SchemaConformance_Success validates that a successful budget
// fetch produces JSON that passes budget.schema.json (BudgetResponse shape).
func TestBudgetTool_SchemaConformance_Success(t *testing.T) {
	upstream := newBudgetSchemaUpstream(`{
		"user_id":"u1",
		"instances":[{"instance_id":"i1","instance_name":"prod","teams":[
			{"id":"t1","name":"Platform","budget_limit":100,"usage":25}
		]}]
	}`)
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "topsecret",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	_ = tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil)

	assertValidBudgetSchema(t, &buf)
}

// TestBudgetTool_SchemaConformance_Unlimited validates the unlimited account
// shape (unlimited:true, max_budget:0, remaining:0) passes budget.schema.json.
func TestBudgetTool_SchemaConformance_Unlimited(t *testing.T) {
	upstream := newBudgetSchemaUpstream(`{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":-1,"usage":5}
	]}]}`)
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	_ = tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil)

	assertValidBudgetSchema(t, &buf)
}

// TestBudgetTool_SchemaConformance_UpstreamError validates that when the
// upstream returns an error the budget tool still emits JSON that passes
// budget.schema.json (BudgetErrorResponse shape).
func TestBudgetTool_SchemaConformance_UpstreamError(t *testing.T) {
	// Empty profileBody → upstream returns 500.
	upstream := newBudgetSchemaUpstream("")
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    upstream.URL,
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	// The tool is expected to return a non-nil error, but stdout must still
	// be valid JSON matching budget.schema.json.
	_ = tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget", nil)

	assertValidBudgetSchema(t, &buf)
}

// TestBudgetTool_SchemaConformance_APIBaseFlagOverride validates that the
// --api-base flag path also produces schema-conformant output.
func TestBudgetTool_SchemaConformance_APIBaseFlagOverride(t *testing.T) {
	upstream := newBudgetSchemaUpstream(`{"instances":[{"instance_id":"i","teams":[
		{"id":"t","budget_limit":200,"usage":0}
	]}]}`)
	defer upstream.Close()

	cfg := &server.Config{
		Name:       "bob",
		APIKey:     makeJWTKey(),
		HMACSecret: "s",
		APIBase:    "http://127.0.0.1:1", // unreachable — overridden by flag
		MaxRetries: 1,
	}

	var buf bytes.Buffer
	_ = tool.RunTool(context.Background(), &buf, io.Discard, cfg, "budget",
		[]string{"--api-base", upstream.URL})

	assertValidBudgetSchema(t, &buf)
}
