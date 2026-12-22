//go:build integration

package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

type jointHeartbeatInput struct {
	Challenge  string
	Generation hostruntime.HostGeneration
	Capture    hostruntime.QualificationProvenance
	Accepted   hostruntime.AcceptedQualificationProvenance
}

// Prepare the verified records while the root process can read the workspace.
func prepareJointHeartbeat(t *testing.T, ctx context.Context, cfg nodeclient.Config, pin jointtest.ClientPin, q hostruntime.RecoveryInventoryRequest, public, challenge, receipt string) jointHeartbeatInput {
	t.Helper()
	resume := challenge != ""
	g := q.OldGeneration
	if pin.NodeID != q.NodeID || cfg.ExpectedNodeID != q.NodeID || !g.ValidQualificationGeneration() || g.RuntimeProfileSHA256 == "" || resume != (receipt != "") {
		t.Fatal("inconsistent heartbeat inputs")
	}
	var capture hostruntime.QualificationProvenance
	var accepted hostruntime.AcceptedQualificationProvenance
	if resume {
		workspace, err := os.Open(q.FleetProfile.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer workspace.Close()
		a, err := hostruntime.VerifyAcceptedQualificationAt(ctx, workspace, q.FleetProfile, q.NodeID, public, challenge, receipt)
		if err != nil || a.GenerationSHA256 != g.SHA256() {
			t.Fatal("unverified heartbeat qualification", err)
		}
		read := func(suffix string, v any) {
			t.Helper()
			raw, err := ReadProtectedFile(filepath.Join(q.FleetProfile.Workspace, "qualification-provenance", challenge+suffix), 16384)
			if err != nil || json.Unmarshal(raw, v) != nil || !bytes.Equal(raw, dvJSON(t, v)) {
				t.Fatal("invalid heartbeat helper record", suffix, err)
			}
		}
		read(".capture.json", &capture)
		read(".accepted.json", &accepted)
		if accepted.Acceptance != a || !accepted.ValidFor(capture, public) {
			t.Fatal("heartbeat helper records changed")
		}
	}

	return jointHeartbeatInput{Challenge: challenge, Generation: g, Capture: capture, Accepted: accepted}
}

// The first process stops at the smoke hook after the client saves Started.
// On restart the hook returns the fixture's recorded smoke. SQL checks the
// result again and the local relay replays the historical signed helper grant.
func runJointHeartbeat(t *testing.T, ctx context.Context, cfg nodeclient.Config, pin jointtest.ClientPin, calls <-chan jointCommandCall, send, receive func(any), in jointHeartbeatInput) {
	t.Helper()
	challenge, g := in.Challenge, in.Generation
	capture, accepted := in.Capture, in.Accepted
	resume := challenge != ""

	cfg.AutoQualification = true
	if cfg.HelperSocket == "" {
		cfg.HelperSocket = "/run/shapebox/joint-helper.sock"
	}
	client, err := nodeclient.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.EnsureEnrolled(ctx); err != nil {
		t.Fatal(err)
	}
	client.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
	var smokeID string
	client.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
		return hostruntime.GenerationObservation{
			Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256(),
			RestrictedNetwork: true, RuntimeProfiles: []string{g.RuntimeProfileSHA256},
		}, nil
	}, func(_ context.Context, _, id string) (hostruntime.Receipt, error) {
		smokeID = id
		if !resume || id != challenge {
			return hostruntime.Receipt{}, errors.New("joint smoke unavailable")
		}
		return capture.Receipt, nil
	})
	bound := false
	if resume {
		client.SetQualificationProvenanceHelpers(func(_ context.Context, _, id string) (*hostruntime.QualificationProvenance, error) {
			if id != challenge {
				return nil, errors.New("unexpected provenance challenge")
			}
			return &capture, nil
		}, func(_ context.Context, _ string, a hostruntime.QualificationProvenanceAcceptance, grant executiongrant.Grant) error {
			if a != accepted.Acceptance || grant != accepted.Grant {
				return errors.New("unexpected provenance authorization")
			}
			bound = true
			return nil
		})
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	finished := make(chan struct{})
	defer func() {
		cancel()
		<-finished
	}()
	go func() {
		defer close(finished)
		done <- client.Heartbeat(ctx)
	}()
	next := func(path string) jointCommandCall {
		t.Helper()
		select {
		case call := <-calls:
			if call.path != path || call.certificate != pin.Certificate {
				t.Fatal("unexpected heartbeat request", path)
			}
			return call
		case err := <-done:
			t.Fatal("heartbeat ended before", path, err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return jointCommandCall{}
	}
	exchange := func(path string, reply any) {
		t.Helper()
		call := next(path)
		send(jointtest.QualificationCall{Certificate: call.certificate, Path: path, Body: call.body})
		receive(reply)
		call.reply <- dvJSON(t, reply)
	}
	var node enrollment.Node
	exchange("/v1/nodes/heartbeat", &node)
	if node.ID != pin.NodeID || !resume && node.Sequence != 1 || resume && node.Sequence != 2 {
		t.Fatal("unexpected SQL heartbeat sequence or node")
	}
	var issued enrollment.QualificationChallenge
	if !resume {
		exchange("/v1/nodes/qualification/challenge", &issued)
	} else {
		var result enrollment.QualificationResult
		exchange("/v1/nodes/qualification/result", &result)
		call := next("/v1/nodes/qualification/provenance-authorize")
		if !bytes.Equal(call.body, dvJSON(t, capture)) {
			t.Fatal("unexpected provenance request")
		}
		call.reply <- dvJSON(t, machines.QualificationProvenanceAuthorization{Acceptance: accepted.Acceptance, Grant: accepted.Grant})
	}
	select {
	case err := <-done:
		if !resume {
			if smokeID == "" || smokeID != issued.ID || !nodeclient.HeartbeatAccepted(err) || !nodeclient.Retryable(err) {
				t.Fatal("expected interruption at the issued smoke challenge", err)
			}
		} else if err != nil || smokeID != challenge || !bound {
			t.Fatal("expected resumed heartbeat with bound provenance", err)
		}
	case <-calls:
		t.Fatal("unexpected additional heartbeat request")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
