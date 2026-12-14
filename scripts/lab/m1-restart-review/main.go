// Command m1-restart-review checks only R2 process continuity offline.
// Supply one private JSON object on stdin. The approval, operation ID and
// control-plane binary digest require independent verification.
package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

const maxInput = 65536

// Keep the plan's own JSON tags and the exported observer field names.
// At is monotonic nanoseconds. Order is before/after control-plane restart,
// then before/after node restart.
type request struct {
	Approval           m1review.Approval          `json:"approval"`
	Plan               serviceinstall.Plan        `json:"plan"`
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
	s := req.Snapshots
	return m1review.ReviewRestartContinuity(req.Approval, req.Plan, req.Operation, req.ControlPlaneSHA256, s[0], s[1], s[2], s[3]) == nil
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
