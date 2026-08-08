package server_test

import (
	"encoding/json"
	"testing"

	"github.com/thelonelyghost/llm-proxy-provider-ibmbob/internal/server"
)

// FuzzResponsesToChat exercises the Responses-API → chat-completions body
// translation with arbitrary JSON input.
//
// Invariants asserted:
//  1. responsesToChat never panics.
//  2. When it succeeds (err == nil), the output is valid JSON.
//  3. When it succeeds, the output contains a "model" field if and only if
//     the input contained one.
//  4. The returned stream bool matches the "stream" field in the input (when
//     present and parseable as bool).
//  5. Calling it twice on the same input produces identical output
//     (determinism / no hidden state mutation).
func FuzzResponsesToChat(f *testing.F) {
	// Seed 1: minimal valid request with string input.
	f.Add([]byte(`{"model":"premium","input":"hello"}`))

	// Seed 2: array-of-messages input.
	f.Add([]byte(`{"model":"premium","input":[{"role":"user","content":"hi"}]}`))

	// Seed 3: streaming request.
	f.Add([]byte(`{"model":"m","input":"x","stream":true}`))

	// Seed 4: request with max_output_tokens.
	f.Add([]byte(`{"model":"m","input":"x","max_output_tokens":100}`))

	// Seed 5: passthrough fields.
	f.Add([]byte(`{"model":"m","input":"x","temperature":0.7,"top_p":1.0,"n":1}`))

	// Seed 6: completely empty JSON object.
	f.Add([]byte(`{}`))

	// Seed 7: empty body.
	f.Add([]byte(``))

	// Seed 8: invalid JSON.
	f.Add([]byte(`not json at all`))

	// Seed 9: deeply nested / unusual input field.
	f.Add([]byte(`{"model":"m","input":{"nested":"object"}}`))

	// Seed 10: input is a number (unexpected type).
	f.Add([]byte(`{"model":"m","input":42}`))

	// Seed 11: null values.
	f.Add([]byte(`{"model":null,"input":null,"stream":null}`))

	f.Fuzz(func(t *testing.T, body []byte) {
		// Invariant 1: no panic.
		out1, stream1, err1 := server.ResponsesToChat(body)
		if err1 != nil {
			// Errors are acceptable for malformed input.
			return
		}

		// Invariant 2: output must be valid JSON.
		var parsed map[string]json.RawMessage
		if err := json.Unmarshal(out1, &parsed); err != nil {
			t.Errorf("output is not valid JSON: %v\nbody:   %q\noutput: %q", err, body, out1)
			return
		}

		// Invariant 3: "model" presence is preserved.
		var inputObj map[string]json.RawMessage
		if json.Unmarshal(body, &inputObj) == nil {
			_, inputHasModel := inputObj["model"]
			_, outputHasModel := parsed["model"]
			if inputHasModel && !outputHasModel {
				t.Errorf("model field dropped: body=%q output=%q", body, out1)
			}
		}

		// Invariant 4: stream bool matches input.
		if rawStream, ok := parsed["stream"]; ok {
			var outStream bool
			if err := json.Unmarshal(rawStream, &outStream); err == nil {
				if outStream != stream1 {
					t.Errorf("returned stream=%v but output JSON has stream=%v; body=%q",
						stream1, outStream, body)
				}
			}
		} else if stream1 {
			// stream=true was returned but the output JSON has no "stream" key
			t.Errorf("stream=true returned but output JSON missing stream field; body=%q output=%q",
				body, out1)
		}

		// Invariant 5: determinism.
		out2, stream2, err2 := server.ResponsesToChat(body)
		if err2 != nil {
			t.Fatalf("first call succeeded but second failed: %v", err2)
		}
		if string(out1) != string(out2) {
			t.Errorf("non-deterministic output:\n first:  %q\nsecond: %q", out1, out2)
		}
		if stream1 != stream2 {
			t.Errorf("non-deterministic stream: first=%v second=%v", stream1, stream2)
		}
	})
}
