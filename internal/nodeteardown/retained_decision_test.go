package nodeteardown

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestRetainedDecisionMatches(t *testing.T) {
	host := Host{Hostname: "original", MachineIDHash: FileSHA256([]byte("machine"))}
	install := FileSHA256([]byte("installation"))
	d := Decision{
		Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill,
		Hostname: host.Hostname, MachineIDHash: host.MachineIDHash, InstallPlanDigest: install,
		Enrollment: EnrollmentEnrolled, NodeID: "original-node", WorkloadTeardown: WorkloadTeardownCompleted,
		Reason: "fixture teardown", DecidedBy: "reviewer", Reference: "original-review",
	}
	encode := func(d Decision) []byte {
		t.Helper()
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(d)
	cp := CP{
		Enrollment: d.Enrollment, NodeID: d.NodeID, Binding: BindingDecisionRecord,
		Verification: VerificationCPUnverified, Use: UseLabDrill, DecisionSHA256: FileSHA256(raw),
	}
	if !retainedDecisionMatches(cp, host, install, raw) {
		t.Fatal("original completed decision refused")
	}

	// Pin each candidate to its own bytes so the digest check alone cannot
	// hide a missing policy, identity or canonical encoding check.
	for name, change := range map[string]func(*Decision){
		"accepted loss": func(v *Decision) { v.WorkloadTeardown = WorkloadTeardownAcceptedLoss },
		"hostname":      func(v *Decision) { v.Hostname = "replacement" },
		"machine":       func(v *Decision) { v.MachineIDHash = FileSHA256([]byte("other machine")) },
		"node":          func(v *Decision) { v.NodeID = "replacement-node" },
		"installation":  func(v *Decision) { v.InstallPlanDigest = FileSHA256([]byte("new installation")) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := d
			change(&candidate)
			b := encode(candidate)
			if _, err := DecodeDecision(b); err != nil {
				t.Fatal("invalid fixture decision", err)
			}
			pin := cp
			pin.DecisionSHA256 = FileSHA256(b)
			if retainedDecisionMatches(pin, host, install, b) {
				t.Fatal("accepted ineligible decision")
			}
		})
	}
	t.Run("never enrolled", func(t *testing.T) {
		cancelled := d
		cancelled.Enrollment, cancelled.NodeID, cancelled.WorkloadTeardown = EnrollmentNeverEnrolled, "", ""
		cancelled.TicketID, cancelled.ReservedNodeID, cancelled.TicketCancellation = "ticket", d.NodeID, TicketCancelledWithdrawn
		b := encode(cancelled)
		if _, err := DecodeDecision(b); err != nil {
			t.Fatal("invalid ticket cancellation", err)
		}
		pin := CP{Enrollment: cancelled.Enrollment, Binding: BindingTicketCancellation,
			TicketID: cancelled.TicketID, ReservedNodeID: cancelled.ReservedNodeID,
			Verification: VerificationCPUnverified, Use: UseLabDrill, DecisionSHA256: FileSHA256(b)}
		if retainedDecisionMatches(pin, host, install, b) {
			t.Fatal("ticket cancellation supplied workload evidence")
		}
	})
	for name, b := range map[string][]byte{
		"malformed":  raw[:len(raw)-1],
		"duplicate":  bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"whitespace": append(bytes.Clone(raw), '\n'),
	} {
		t.Run(name, func(t *testing.T) {
			pin := cp
			pin.DecisionSHA256 = FileSHA256(b)
			if retainedDecisionMatches(pin, host, install, b) {
				t.Fatal("accepted malformed or noncanonical decision")
			}
		})
	}
	t.Run("different digest", func(t *testing.T) {
		other := d
		other.Reference = "another-review"
		if retainedDecisionMatches(cp, host, install, encode(other)) {
			t.Fatal("accepted a different review for the same installation")
		}
	})
}

func TestRetainedDecisionsByInstallation(t *testing.T) {
	host, pins, observed, decisions := retainedDecisionFixture(t, nil)
	originals := make([]retainedInstallation, len(decisions))
	for i, j := range observed.Journals {
		r, err := DecodeReceipt(j.Receipt)
		if err != nil {
			t.Fatal(err)
		}
		originals[i] = retainedInstallation{
			expected: installationObservation{NodeID: r.CP.NodeID, Journal: r.Install},
			decision: decisions[i],
		}
	}
	if !retainedChainMatches(host, pins, observed) || !retainedDecisionsMatch(host, pins, observed.Journals, originals) {
		t.Fatal("refused complete independent decisions")
	}
	first, second := originals[0], originals[1]
	exchanged, reused := first, second
	exchanged.decision, reused.decision = second.decision, first.decision
	for name, candidate := range map[string][]retainedInstallation{
		"missing":                 {first},
		"exchanged":               {exchanged, reused},
		"reused":                  {first, reused},
		"extra":                   {first, second, first},
		"exchanged installations": {second, first},
		"reused installation":     {first, first},
	} {
		t.Run(name, func(t *testing.T) {
			if retainedDecisionsMatch(host, pins, observed.Journals, candidate) {
				t.Fatal("accepted incorrect decision coverage")
			}
		})
	}
	// Keep both decisions correct while exchanging one original pin.
	for name, change := range map[string]func(*installationObservation){
		"original node": func(v *installationObservation) { v.NodeID = first.expected.NodeID },
		"original plan": func(v *installationObservation) { v.Journal.PlanDigest = first.expected.Journal.PlanDigest },
		"original file": func(v *installationObservation) {
			v.Journal.InstallPlanFileSHA256 = first.expected.Journal.InstallPlanFileSHA256
		},
		"original intent":     func(v *installationObservation) { v.Journal.IntentSHA256 = first.expected.Journal.IntentSHA256 },
		"original completion": func(v *installationObservation) { v.Journal.CompleteSHA256 = first.expected.Journal.CompleteSHA256 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := second
			change(&changed.expected)
			if retainedDecisionsMatch(host, pins, observed.Journals, []retainedInstallation{first, changed}) {
				t.Fatal("accepted mismatched installation")
			}
		})
	}
}
