// Command m1-restart-review checks only R2 process continuity offline.
// Supply one private JSON object on stdin. The approval, operation ID and
// control-plane binary digest require independent verification.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

const maxInput = 65536

// Keep the plan's own JSON tags and the exported observer field names.
// At is monotonic nanoseconds. Order is before/after control-plane restart,
// then before/after node restart.
type request struct {
	Recovery           *recoveryreview.Pins       `json:"recovery,omitempty"`
	Approval           m1review.Approval          `json:"approval"`
	Plan               serviceinstall.Plan        `json:"plan"`
	NodeConfigSource   []byte                     `json:"node_config_source"`
	Operation          string                     `json:"operation"`
	ControlPlaneSHA256 string                     `json:"control_plane_sha256"`
	Snapshots          []m1review.RestartSnapshot `json:"snapshots"`
}

func review(src io.Reader) bool {
	raw, err := io.ReadAll(io.LimitReader(src, maxInput+1))
	if err != nil || len(raw) > maxInput {
		return false
	}
	// Reject duplicate names and invalid Unicode before typed decoding.
	// Compare the full wire shape independent of field order and whitespace,
	// preserving integers exactly. A missing or null Restarts must never
	// become evidence for zero automatic restarts.
	input := jsontext.Value(raw)
	order := jsontext.ReorderRawObjects(true)
	var req request
	if input.Format(order) != nil || json.Unmarshal(input, &req) != nil || len(req.Snapshots) != 4 {
		return false
	}
	encoded, err := json.Marshal(req)
	expected := jsontext.Value(encoded)
	if err != nil || expected.Format(order) != nil || !bytes.Equal(input, expected) {
		return false
	}
	// Match each observation to the independent approval. The continuity
	// reviewer separately checks the observations against the sealed plan.
	var approved recoveryreview.Pins
	if req.Recovery != nil {
		approved = *req.Recovery
		if approved.StateInode == 0 || approved.ParentInode == 0 {
			return false
		}
	}
	s := req.Snapshots
	for _, snapshot := range s {
		if snapshot.Recovery != approved {
			return false
		}
	}
	if m1review.ReviewRestartContinuity(req.Approval, req.Plan, req.Operation, req.ControlPlaneSHA256, s[0], s[1], s[2], s[3]) != nil {
		return false
	}
	// The format-4 source pin covers the original bytes, including whitespace.
	// Reject ambiguous names inside the base64 payload as well as the envelope.
	var cfg nodeclient.Config
	if len(req.NodeConfigSource) > 16384 || jsonv2.Unmarshal(req.NodeConfigSource, &cfg, jsonv2.RejectUnknownMembers(true)) != nil ||
		cfg.ExpectedNodeID != req.Approval.NodeID || cfg.AutoQualification != req.Plan.AutomaticQualification ||
		cfg.ServerCAFile != req.Plan.ServerCA.Path || cfg.NodeCAFile != req.Plan.NodeCA.Path {
		return false
	}
	// Reproduce the installer's path rewrites only after checking its source
	// pin. Continuity above binds all four node IDs and installed digests.
	installed, err := serviceinstall.DeriveTeardownFile(req.Plan, "/etc/shapebox-services/node.json", req.NodeConfigSource)
	return err == nil && fmt.Sprintf("%x", sha256.Sum256(installed)) == s[0].NodeConfigSHA256
}

func run(args []string, src io.Reader, dst io.Writer) bool {
	passed := len(args) == 0 && review(src)
	_, err := fmt.Fprintf(dst, `{"scope":"r2_restart_continuity","passed":%t}`+"\n", passed)
	return err == nil && passed
}

func main() {
	if !run(os.Args[1:], os.Stdin, os.Stdout) {
		os.Exit(1)
	}
}
