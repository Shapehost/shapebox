// Command r8-failure-summary projects one private qualification journal
// receipt to a small diagnostic. It does not grant readiness or recovery.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

const maxReceipt = 65536 // hostruntime.journalRecordFile

var operationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Never embed a receipt, arbitrary strings, map keys or error details here.
type summary struct {
	Scope                 string                      `json:"scope"`
	StartedAt             time.Time                   `json:"started_at"`
	CompletedAt           time.Time                   `json:"completed_at"`
	ErrorCode             string                      `json:"error_code"`
	GuestReady            bool                        `json:"guest_ready"`
	BlockProbeVerified    bool                        `json:"block_probe_verified"`
	CleanupVerified       bool                        `json:"cleanup_verified"`
	SourceImagesUnchanged *bool                       `json:"source_images_unchanged,omitempty"`
	NetworkPassed         *bool                       `json:"network_passed,omitempty"`
	FailedStage           string                      `json:"failed_stage,omitempty"`
	IPv6Observation       hostruntime.IPv6Observation `json:"ipv6_observation,omitempty"`
	IPv6Denied            *bool                       `json:"ipv6_denied,omitempty"`
	IPv6Drops             *uint64                     `json:"last_recorded_ipv6_drops,omitempty"`
}

func collect(src io.Reader, dst io.Writer) bool {
	raw, err := io.ReadAll(io.LimitReader(src, maxReceipt+1))
	var r hostruntime.Receipt
	if err != nil || len(raw) > maxReceipt || json.Unmarshal(raw, &r) != nil {
		return false
	}
	// The journal writes json.Marshal bytes without a newline. Require that
	// same encoding to reject missing fields, aliases and duplicate keys,
	// including those in nested evidence.
	canonical, err := json.Marshal(r)
	g := r.HostGeneration
	if err != nil || !bytes.Equal(raw, canonical) ||
		r.Version != 2 || r.Scope != "linux_smoke_only" || r.Ready || r.Success || r.ErrorCode != "smoke_failed" ||
		!r.Evidence.CleanupVerified || !operationID.MatchString(r.OperationID) ||
		r.StartedAt.IsZero() || !r.CompletedAt.After(r.StartedAt) ||
		!g.ValidQualificationGeneration() || g.SHA256() != r.GenerationSHA256 || g.ProfileSHA256 != r.ProfileSHA256 {
		return false
	}
	e := r.Evidence
	out := summary{
		Scope: "r8_qualification_failure", StartedAt: r.StartedAt.UTC(), CompletedAt: r.CompletedAt.UTC(),
		ErrorCode: "smoke_failed", GuestReady: e.GuestReady, BlockProbeVerified: e.BlockProbeVerified,
		CleanupVerified: e.CleanupVerified,
	}
	if s := e.Storage; s != nil && s.RootImageCloned && s.DataImageCloned {
		out.SourceImagesUnchanged = &s.SourceImagesUnchanged
	}
	if n := e.Network; n != nil {
		passed := n.Passed()
		out.NetworkPassed = &passed
	}
	if n := e.Network; n != nil && n.IPv6Observation != "" {
		if n.FailedStage != "ipv6-deny" || n.IPv6Denied ||
			(n.IPv6Observation != hostruntime.IPv6ObservationIncomplete && n.IPv6Observation != hostruntime.IPv6ObservationUnverified) {
			return false
		}
		out.IPv6Observation = n.IPv6Observation
	}
	if n := e.Network; n != nil && n.FailedStage != "" {
		out.FailedStage = "other"
		if n.FailedStage == "ipv6-config" {
			out.FailedStage = "ipv6-config"
		} else if n.FailedStage == "ipv6-deny" {
			out.FailedStage = "ipv6-deny"
			out.IPv6Denied = &n.IPv6Denied
			if drops, ok := n.Counters["ipv6_drops"]; ok {
				out.IPv6Drops = &drops
			}
		}
	}
	return json.NewEncoder(dst).Encode(out) == nil
}

func main() {
	if len(os.Args) != 1 || !collect(os.Stdin, os.Stdout) {
		fmt.Fprintln(os.Stderr, "R8 failure summary refused")
		os.Exit(1)
	}
}
