package userclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/transitiontest/admissiontest"
)

func TestCheckpointCommandHashGoldenPerKind(t *testing.T) {
	cases := admissiontest.Cases()
	kinds := CheckpointCommandHashKinds()
	if len(cases) != len(kinds) {
		t.Fatalf("%d golden cases for %d kinds", len(cases), len(kinds))
	}
	seen := map[string]bool{}
	for i, c := range cases {
		if c.Kind != kinds[i] || len(c.CommandSHA256) != 64 || seen[c.CommandSHA256] {
			t.Fatalf("golden %s missing, out of order or reused", c.Kind)
		}
		seen[c.CommandSHA256] = true
		got, e := CheckpointCommandHash(c.Kind, c.Body)
		if e != nil {
			t.Fatal(c.Kind, e)
		}
		want := CommandHash{Version: 1, Kind: c.Kind, NodeCommand: c.NodeCommand, Phase: c.Phase, OperationID: c.OperationID, CheckpointID: c.CheckpointID, NodeID: c.NodeID, CommandSHA256: c.CommandSHA256}
		if got != want {
			t.Fatalf("%s:\n got %+v\nwant %+v", c.Kind, got, want)
		}
	}
}

// A response for one admission must never yield a hash under another kind.
func TestCheckpointCommandHashRefusesEveryOtherKind(t *testing.T) {
	for _, c := range admissiontest.Cases() {
		for _, kind := range append(CheckpointCommandHashKinds(), "transition-observation", "") {
			if kind == c.Kind {
				continue
			}
			if got, e := CheckpointCommandHash(kind, c.Body); e == nil {
				t.Fatalf("%s response accepted as %s: %+v", c.Kind, kind, got)
			}
		}
	}
}

func mutateAdmission(t *testing.T, raw []byte, field string, edit func(envelope, inner map[string]any)) []byte {
	t.Helper()
	var envelope map[string]any
	if e := json.Unmarshal(raw, &envelope); e != nil {
		t.Fatal(e)
	}
	inner, _ := envelope[field].(map[string]any)
	edit(envelope, inner)
	out, e := json.Marshal(envelope)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestCheckpointCommandHashRefusesAlteredResponses(t *testing.T) {
	byKind := map[string]admissiontest.Case{}
	for _, c := range admissiontest.Cases() {
		byKind[c.Kind] = c
	}
	for _, c := range admissiontest.Cases() {
		field := c.Envelope
		for name, body := range map[string][]byte{
			"empty":            nil,
			"blank":            []byte(" \n"),
			"array":            []byte("[]"),
			"null":             []byte("null"),
			"trailing":         append(append([]byte{}, c.Body...), []byte("{}")...),
			"truncated":        c.Body[:len(c.Body)/2],
			"oversize":         append(bytes.Repeat([]byte(" "), 2<<20+2), c.Body...),
			"inner_null":       mutateAdmission(t, c.Body, field, func(e, _ map[string]any) { e[field] = nil }),
			"inner_missing":    mutateAdmission(t, c.Body, field, func(e, _ map[string]any) { delete(e, field) }),
			"unknown_envelope": mutateAdmission(t, c.Body, field, func(e, _ map[string]any) { e["grant"] = map[string]any{} }),
			"replayed_string":  mutateAdmission(t, c.Body, field, func(e, _ map[string]any) { e["replayed"] = "true" }),
			"unknown_inner":    mutateAdmission(t, c.Body, field, func(_, i map[string]any) { i["force"] = true }),
			"unknown_command":  mutateAdmission(t, c.Body, field, func(_, i map[string]any) { commandOf(i)["force"] = true }),
			"invalid_command":  mutateAdmission(t, c.Body, field, func(_, i map[string]any) { commandOf(i)["version"] = 99 }),
			"command_op_upper": mutateAdmission(t, c.Body, field, func(_, i map[string]any) { commandOf(i)["operation_id"] = strings.Repeat("A", 32) }),
		} {
			if got, e := CheckpointCommandHash(c.Kind, body); e == nil {
				t.Fatalf("%s/%s accepted: %+v", c.Kind, name, got)
			}
		}
	}
	// Static bindings the node-agent checks before journaling a selection.
	for kind, edits := range map[string]map[string]func(map[string]any){
		"resume-retirement": {
			"checkpoint": func(i map[string]any) { i["id"] = strings.Repeat("0", 32) },
			"node":       func(i map[string]any) { i["node_id"] = strings.Repeat("0", 32) },
		},
		"resume-disposal": {
			"operation":  func(i map[string]any) { i["operation_id"] = strings.Repeat("0", 32) },
			"checkpoint": func(i map[string]any) { i["checkpoint_id"] = strings.Repeat("0", 32) },
			"retirement": func(i map[string]any) { i["retirement_operation_id"] = strings.Repeat("0", 32) },
			"resume":     func(i map[string]any) { i["resume_operation_id"] = strings.Repeat("0", 32) },
			"budget":     func(i map[string]any) { i["copy_disk_mib"] = 1 },
		},
		"transition-resume": {
			"checkpoint": func(i map[string]any) { i["checkpoint_id"] = strings.Repeat("0", 32) },
		},
		"transition-collect": {
			"checkpoint": func(i map[string]any) { i["checkpoint_id"] = "not-hex" },
		},
	} {
		c := byKind[kind]
		for name, edit := range edits {
			edit := edit
			body := mutateAdmission(t, c.Body, c.Envelope, func(_, i map[string]any) { edit(i) })
			if got, e := CheckpointCommandHash(kind, body); e == nil {
				t.Fatalf("%s/%s accepted: %+v", kind, name, got)
			}
		}
	}
}

func commandOf(inner map[string]any) map[string]any {
	if c, ok := inner["command"].(map[string]any); ok {
		return c
	}
	return inner["resume_retirement_command"].(map[string]any)
}

// The disposal status read (GET .../checkpoint-resume-disposals/{id}) omits
// "replayed"; both shapes name the same command.
func TestCheckpointCommandHashAcceptsDisposalStatusShape(t *testing.T) {
	for _, c := range admissiontest.Cases() {
		body := mutateAdmission(t, c.Body, c.Envelope, func(e, _ map[string]any) { delete(e, "replayed") })
		got, e := CheckpointCommandHash(c.Kind, body)
		if e != nil || got.CommandSHA256 != c.CommandSHA256 {
			t.Fatal(c.Kind, e)
		}
	}
}

// insertBefore places extra immediately before the first occurrence of anchor.
func insertBefore(t *testing.T, body []byte, anchor, extra string) []byte {
	t.Helper()
	i := bytes.Index(body, []byte(anchor))
	if i < 0 {
		t.Fatalf("anchor %s absent", anchor)
	}
	return append(append(append([]byte{}, body[:i]...), extra...), body[i:]...)
}

// encoding/json keeps the last of duplicate keys and matches field names
// case-insensitively, so an earlier duplicate is what a reader sees while the
// later one is what would be hashed. Every such response is refused.
func TestCheckpointCommandHashRefusesDuplicateKeys(t *testing.T) {
	zero := strings.Repeat("0", 32)
	for _, c := range admissiontest.Cases() {
		for name, body := range map[string][]byte{
			"envelope":          insertBefore(t, c.Body, `"`+c.Envelope+`":`, `"`+c.Envelope+`":{},`),
			"envelope_replayed": insertBefore(t, c.Body, `"replayed":`, `"replayed":true,`),
			"exact":             insertBefore(t, c.Body, `"operation_id":"`, `"operation_id":"`+zero+`",`),
			"case_folded":       insertBefore(t, c.Body, `"operation_id":"`, `"OPERATION_ID":"`+zero+`",`),
			"kelvin_folded":     insertBefore(t, c.Body, `"checkpoint_id":"`, "\"chec\u212apoint_id\":\""+zero+`",`),
			"long_s_folded":     insertBefore(t, c.Body, `"issued_at":"`, "\"i\u017f\u017fued_at\":\"2026-01-01T00:00:00Z\","),
		} {
			if got, e := CheckpointCommandHash(c.Kind, body); e == nil {
				t.Fatalf("%s/%s accepted: %+v", c.Kind, name, got)
			}
		}
	}
}

func TestUniqueKeys(t *testing.T) {
	for in, want := range map[string]bool{
		`{"a":[{"k":1},{"k":2}],"b":{"k":1},"k":[1,{"k":{}}],"c":[]}`: true,
		`[{"a":1},{"a":1}]`:                  true,
		`{"a":{"b":1},"c":{"b":2}}`:          true,
		`"scalar"`:                           true,
		`{"a":1,"a":1}`:                      false,
		`{"a":{"x":1,"X":2}}`:                false,
		`[{"a":1,"a":1}]`:                    false,
		`{"a":[1,2],"a":3}`:                  false,
		`{"a":{"b":1},"a":2}`:                false,
		`{"a":[{"b":1}],"c":{"d":[]},"A":0}`: false,
		"{\"sx\":1,\"\u017fx\":2}":           false,
	} {
		if got := uniqueKeys([]byte(in)); got != want {
			t.Fatalf("%s: got %v want %v", in, got, want)
		}
	}
}

// The ownership-observation response carries an execution grant. It is not an
// admission, is refused under every kind, and no refusal echoes its contents.
func TestCheckpointCommandHashRefusesOwnershipObservationGrant(t *testing.T) {
	const signature = "c2VjcmV0LWdyYW50LXNpZ25hdHVyZQ"
	at := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	q := transitiontest.Observation(at)
	grant := map[string]any{"payload": map[string]any{"scope": "checkpoint_transition_ownership_observation", "operation_id": q.ChallengeID, "command_sha256": q.SHA256()}, "signature": signature}
	for _, body := range []map[string]any{
		{"request": q, "grant": grant},
		{"checkpoint": q, "grant": grant},
		{"checkpoint": q, "replayed": false},
	} {
		raw, e := json.Marshal(body)
		if e != nil {
			t.Fatal(e)
		}
		for _, kind := range append(CheckpointCommandHashKinds(), "transition-observation") {
			got, e := CheckpointCommandHash(kind, raw)
			if e == nil || got != (CommandHash{}) || strings.Contains(e.Error(), signature) || strings.Contains(e.Error(), q.ChallengeID) {
				t.Fatalf("%s: observation response yielded %+v, %v", kind, got, e)
			}
		}
	}
}

// Independent cross-check of two goldens: the domain-separated SHA-256 of the
// command bytes exactly as the CP wrote them, with the domain strings written
// here as literals rather than taken from the hostruntime code under test.
func TestCheckpointCommandHashGoldenIndependentPreimage(t *testing.T) {
	for kind, domain := range map[string]string{
		"resume-disposal":    "agents-cloud/checkpoint-resume-disposal-command/v1",
		"transition-cleanup": "agents-cloud/checkpoint-transition-cleanup-command/v1",
	} {
		var c admissiontest.Case
		for _, x := range admissiontest.Cases() {
			if x.Kind == kind {
				c = x
			}
		}
		var envelope, inner map[string]json.RawMessage
		if json.Unmarshal(c.Body, &envelope) != nil || json.Unmarshal(envelope[c.Envelope], &inner) != nil {
			t.Fatal(kind, "decode")
		}
		command := inner["command"]
		sum := sha256.Sum256(append([]byte(domain+"\x00"), command...))
		if len(command) < 1000 || hex.EncodeToString(sum[:]) != c.CommandSHA256 {
			t.Fatalf("%s: independent preimage hash %x differs from golden %s", kind, sum, c.CommandSHA256)
		}
	}
}

// The offline bound is the user client's 2 MiB response bound plus the newline
// `shapebox user` prints; it is written as a literal, not the constant under test.
func TestCheckpointCommandHashInputBound(t *testing.T) {
	c := admissiontest.Cases()[0]
	pad := func(n int) []byte { return append(bytes.Repeat([]byte(" "), n-len(c.Body)), c.Body...) }
	if got, e := CheckpointCommandHash(c.Kind, pad(2097153)); e != nil || got.CommandSHA256 != c.CommandSHA256 {
		t.Fatal("bound refused", e)
	}
	if _, e := CheckpointCommandHash(c.Kind, pad(2097154)); e == nil {
		t.Fatal("bound exceeded")
	}
}
