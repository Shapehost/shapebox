package serviceinstall

import (
	"errors"
	"testing"
	"time"
)

func upgradeReplayFixture() upgradeReplayHistory {
	root, rollback := hash([]byte("fresh install")), hash([]byte("rolled back"))
	first := upgradeReplayBinding{FromReceiptSHA256: root, PlanSHA256: hash([]byte("plan 1")), AuthorizationSHA256: hash([]byte("authorization 1"))}
	second := upgradeReplayBinding{FromReceiptSHA256: rollback, PlanSHA256: hash([]byte("plan 2")), AuthorizationSHA256: hash([]byte("authorization 2"))}
	return upgradeReplayHistory{InstallReceiptSHA256: root, PendingResolved: true, Attempts: []upgradeReplayAttempt{
		{Sequence: 1, AuthorizationID: "00000000000000000000000000000001", DirectoryPlanSHA256: first.PlanSHA256, ReviewedPlan: first, Intent: first, Receipt: first,
			Stages: []string{"intent", "staged", "admission_closed"}, ReopenAbsent: true,
			ReceiptSHA256: rollback, Outcome: "rolled_back"},
		{Sequence: 2, AuthorizationID: "00000000000000000000000000000002", DirectoryPlanSHA256: second.PlanSHA256, ReviewedPlan: second, Intent: second, Receipt: second,
			Stages: []string{"intent", "staged", "admission_closed", "helper_quiescent", "helper_stopped",
				"swap_intent", "swapped", "helper_started", "helper_verified", "admission_reopen_intent",
				"node_started", "node_verified", "completed"},
			ReceiptSHA256: hash([]byte("completed")), Outcome: "completed"},
	}}
}

func requireUpgradeRecovery(t *testing.T, h upgradeReplayHistory, head string) {
	t.Helper()
	if used, err := consumedUpgradeAuthorizations(h, head); !errors.Is(err, ErrRecoveryRequired) || used != nil {
		t.Fatalf("unsafe history yielded %v, %v", used, err)
	}
}

func TestUpgradePlanReplayBindsHistory(t *testing.T) {
	f := newUpgradeFixture(t)
	issuer, request := newUpgradeIssuer(t, f)
	first := issuer.issue(t, f, "rolled back", request)
	h := upgradeReplayFixture()
	h.Attempts[0].Intent.AuthorizationSHA256 = hash(first)
	h.Attempts[0].Receipt = h.Attempts[0].Intent
	h.Attempts[0].ReviewedPlan = h.Attempts[0].Intent
	second := issuer.issue(t, f, "completed", request)
	h.Attempts[1].Intent.AuthorizationSHA256 = hash(second)
	h.Attempts[1].Receipt = h.Attempts[1].Intent
	h.Attempts[1].ReviewedPlan = h.Attempts[1].Intent
	for i, raw := range [][]byte{first, second} {
		grant, err := verifyUpgradeAuthorization(raw, f.e.RuntimeTrust, f.e.NodeID, f.now)
		if err != nil {
			t.Fatal(err)
		}
		h.Attempts[i].AuthorizationID = grant.ID
	}
	head := h.Attempts[1].ReceiptSHA256
	used, err := consumedUpgradeAuthorizations(h, head)
	if err != nil || len(used) != 2 {
		t.Fatalf("verified history yielded %v, %v", used, err)
	}
	f.e.HeadReceiptSHA256, f.b.FromReceiptSHA256, f.e.Consumed = head, head, used
	for _, raw := range [][]byte{first, second} {
		f.b.AuthorizationSHA256 = hash(raw)
		f.check(t, raw, errUpgradeReplay)
	}
	// A newly signed envelope with the same ID must also fail before intent.
	f.a.IssuedAt = f.a.IssuedAt.Add(time.Second)
	for _, attempt := range h.Attempts {
		f.a.ID = attempt.AuthorizationID
		raw := f.sign(t)
		if hash(raw) == attempt.Intent.AuthorizationSHA256 {
			t.Fatal("expected different signed bytes")
		}
		f.check(t, raw, errUpgradeReplay)
	}
	// A rollback preserves the installed generation and allows a fresh
	// authorization. Completion would require new generation evidence.
	h.Attempts = h.Attempts[:1]
	head = h.Attempts[0].ReceiptSHA256
	used, err = consumedUpgradeAuthorizations(h, head)
	if err != nil || len(used) != 1 {
		t.Fatalf("rollback history yielded %v, %v", used, err)
	}
	f.e.HeadReceiptSHA256, f.b.FromReceiptSHA256, f.e.Consumed = head, head, used
	next := issuer.issue(t, f, "new", request)
	f.b.AuthorizationSHA256 = hash(next)
	f.check(t, next, nil)

	fresh := upgradeReplayHistory{InstallReceiptSHA256: head, PendingResolved: true, Attempts: []upgradeReplayAttempt{}}
	if used, err := consumedUpgradeAuthorizations(fresh, head); err != nil || used == nil || len(used) != 0 {
		t.Fatalf("verified fresh install yielded %v, %v", used, err)
	}
}

func TestUpgradePlanReplayInterruption(t *testing.T) {
	h := upgradeReplayFixture()
	a := &h.Attempts[1]
	head := a.ReceiptSHA256
	for i, stage := range a.Stages {
		t.Run(stage, func(t *testing.T) {
			h := upgradeReplayFixture()
			last := &h.Attempts[1]
			last.Stages = last.Stages[:i+1]
			last.Receipt = upgradeReplayBinding{}
			last.ReceiptSHA256 = ""
			last.Outcome = ""
			requireUpgradeRecovery(t, h, h.Attempts[0].ReceiptSHA256)

			// A receipt alone cannot fill a gap or attest rollback after reopening.
			last.Receipt, last.ReceiptSHA256 = a.Receipt, head
			last.Outcome = "completed"
			if i+1 < len(a.Stages) {
				requireUpgradeRecovery(t, h, head)
			}
			last.Outcome = "rolled_back"
			requireUpgradeRecovery(t, h, head) // reopen marker exists or cannot be excluded
			last.ReopenAbsent = true
			if i+2 >= 11 {
				requireUpgradeRecovery(t, h, head)
			} else if used, err := consumedUpgradeAuthorizations(h, head); err != nil || len(used) != 2 {
				t.Fatalf("verified rollback yielded %v, %v", used, err)
			}
		})
	}
}

func TestUpgradePlanReplayRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*upgradeReplayHistory){
		"missing scan":           func(h *upgradeReplayHistory) { h.Attempts = nil },
		"missing root":           func(h *upgradeReplayHistory) { h.InstallReceiptSHA256 = "" },
		"pending or torn marker": func(h *upgradeReplayHistory) { h.PendingResolved = false },
		"truncated tail":         func(h *upgradeReplayHistory) { h.Attempts = h.Attempts[:1] },
		"gap":                    func(h *upgradeReplayHistory) { h.Attempts[1].Sequence++ },
		"fork": func(h *upgradeReplayHistory) {
			a := &h.Attempts[1]
			a.Intent.FromReceiptSHA256 = h.InstallReceiptSHA256
			a.Receipt = a.Intent
			a.ReviewedPlan = a.Intent
		},
		"receipt cycle": func(h *upgradeReplayHistory) {
			h.Attempts[0].ReceiptSHA256 = h.InstallReceiptSHA256
			h.Attempts[1].Intent.FromReceiptSHA256 = h.InstallReceiptSHA256
			h.Attempts[1].Receipt = h.Attempts[1].Intent
			h.Attempts[1].ReviewedPlan = h.Attempts[1].Intent
		},
		"directory substitution": func(h *upgradeReplayHistory) { h.Attempts[0].DirectoryPlanSHA256 = hash(nil) },
		"intent substitution":    func(h *upgradeReplayHistory) { h.Attempts[0].Intent.AuthorizationSHA256 = hash(nil) },
		"receipt substitution":   func(h *upgradeReplayHistory) { h.Attempts[1].Receipt.PlanSHA256 = hash(nil) },
		"matching substitution in both records": func(h *upgradeReplayHistory) {
			h.Attempts[1].Intent.AuthorizationSHA256 = hash(nil)
			h.Attempts[1].Receipt = h.Attempts[1].Intent
		},
		"invalid digest": func(h *upgradeReplayHistory) {
			h.Attempts[1].Intent.AuthorizationSHA256 = ""
			h.Attempts[1].Receipt = h.Attempts[1].Intent
			h.Attempts[1].ReviewedPlan = h.Attempts[1].Intent
		},
		"missing authorization ID":  func(h *upgradeReplayHistory) { h.Attempts[1].AuthorizationID = "" },
		"repeated authorization ID": func(h *upgradeReplayHistory) { h.Attempts[1].AuthorizationID = h.Attempts[0].AuthorizationID },
		"repeated authorization": func(h *upgradeReplayHistory) {
			h.Attempts[1].Intent.AuthorizationSHA256 = h.Attempts[0].Intent.AuthorizationSHA256
			h.Attempts[1].Receipt = h.Attempts[1].Intent
			h.Attempts[1].ReviewedPlan = h.Attempts[1].Intent
		},
		"repeated plan": func(h *upgradeReplayHistory) {
			a := &h.Attempts[1]
			a.DirectoryPlanSHA256 = h.Attempts[0].DirectoryPlanSHA256
			a.Intent.PlanSHA256 = a.DirectoryPlanSHA256
			a.Receipt = a.Intent
			a.ReviewedPlan = a.Intent
		},
		"repeated stage":  func(h *upgradeReplayHistory) { h.Attempts[1].Stages[1] = "intent" },
		"failed rollback": func(h *upgradeReplayHistory) { h.Attempts[0].Outcome = "rollback_failed" },
		"node unverified": func(h *upgradeReplayHistory) { h.Attempts[1].Outcome = "node_unverified" },
		"unknown outcome": func(h *upgradeReplayHistory) { h.Attempts[1].Outcome = "ok" },
	} {
		t.Run(name, func(t *testing.T) {
			h := upgradeReplayFixture()
			head := h.Attempts[1].ReceiptSHA256
			mutate(&h)
			requireUpgradeRecovery(t, h, head)
		})
	}
}
