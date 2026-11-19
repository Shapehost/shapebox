package userclient

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/transitiontest/admissiontest"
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
