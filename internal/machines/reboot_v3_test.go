package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func requireCPRebootV3Refusal(t *testing.T, e error, artifact string, class error) {
	t.Helper()
	var v *RebootVersionRefusal
	if !errors.As(e, &v) || v.Reason != hostruntime.RebootRefusalV3Unsupported || v.Artifact != artifact || !errors.Is(e, class) {
		t.Fatalf("want typed %s refusal of %s (%v), got %v", hostruntime.RebootRefusalV3Unsupported, artifact, class, e)
	}
}

// TestRebootFenceV2HasNoDigest: a fence v2 spelling never hashes, so it can
// never equal a command's FenceSHA256 (step 2 gate in rebootFenceHash). The
// v1 digest and domain are pinned by TestRebootV1FenceAndClosureGolden.
func TestRebootFenceV2HasNoDigest(t *testing.T) {
	v1 := RebootFence{Version: 1, OperationID: strings.Repeat("d", 32), Epoch: 1, RegistrationSHA256: strings.Repeat("e", 64), GraphSHA256: strings.Repeat("f", 64)}
	if rebootFenceHash(v1) == "" {
		t.Fatal("v1 fence lost its digest")
	}
	for name, mutate := range map[string]func(*RebootFence){
		"version 2":   func(f *RebootFence) { f.Version = 2 },
		"set digest":  func(f *RebootFence) { f.OldGenerationsSHA256 = strings.Repeat("1", 64) },
		"lineages":    func(f *RebootFence) { f.Lineages = []RebootOwnerLineage{} },
		"undelivered": func(f *RebootFence) { f.UndeliveredTransitions = []RebootUndeliveredBinding{{}} },
		"complete v2": func(f *RebootFence) {
			f.Version = 2
			f.OldGenerationsSHA256 = strings.Repeat("1", 64)
			f.Lineages = []RebootOwnerLineage{{}}
		},
		"v1 domain reuse": func(f *RebootFence) { f.Lineages = []RebootOwnerLineage{{OwnerOperationID: strings.Repeat("a", 32)}} },
	} {
		t.Run(name, func(t *testing.T) {
			f := v1
			mutate(&f)
			if !f.version2() || rebootFenceHash(f) != "" {
				t.Fatal("fence v2 spelling hashed")
			}
		})
	}
	if rebootFenceDomainV1 == rebootFenceDomainV2 {
		t.Fatal("fence domains not separated")
	}
}

// TestRebootCPV3GateClasses pins the typed CP refusals and their unchanged
// error classes: input is ErrInvalid (400), stored rows are ErrConflict (409).
func TestRebootCPV3GateClasses(t *testing.T) {
	v2 := RebootRegistration{Registration: hostruntime.RecoveryRootRegistration{Version: 2}, Graph: hostruntime.RecoveryGraph{Version: 2}}
	if rebootV3Refusal(v2, ErrInvalid) != nil || rebootStoredV3Refusal(v2, RebootOwnershipClosure{Version: 1}) != nil {
		t.Fatal("version 2 refused by the version 3 gate")
	}
	registration := v2
	registration.Registration.Version = hostruntime.RebootRegistrationVersion3
	requireCPRebootV3Refusal(t, rebootV3Refusal(registration, ErrInvalid), "registration", ErrInvalid)
	requireCPRebootV3Refusal(t, rebootStoredV3Refusal(registration, RebootOwnershipClosure{Version: 1}), "registration", ErrConflict)
	graph := v2
	graph.Graph.Version = hostruntime.RebootRegistrationVersion3
	requireCPRebootV3Refusal(t, rebootV3Refusal(graph, ErrInvalid), "graph", ErrInvalid)
	requireCPRebootV3Refusal(t, rebootStoredV3Refusal(graph, RebootOwnershipClosure{Version: 1}), "graph", ErrConflict)
	for name, closure := range map[string]RebootOwnershipClosure{
		"version 2":           {Version: 2},
		"v1 with set digest":  {Version: 1, OldGenerationsSHA256: strings.Repeat("1", 64)},
		"v1 with lineages":    {Version: 1, Lineages: []RebootOwnerLineage{}},
		"v1 with transitions": {Version: 1, Transitions: []RebootTransitionClosure{{Class: RebootTransitionCollected}}},
		"v1 with cleaned":     {Version: 1, CleanedTransitions: []RebootCleanedTransitionClosure{{}}},
	} {
		t.Run(name, func(t *testing.T) {
			requireCPRebootV3Refusal(t, rebootStoredV3Refusal(v2, closure), "ownership_closure", ErrConflict)
		})
	}
	if errors.Is(rebootV3Refusal(registration, ErrInvalid), ErrConflict) || errors.Is(rebootStoredV3Refusal(registration, RebootOwnershipClosure{}), ErrInvalid) {
		t.Fatal("refusal class leaked")
	}
}
