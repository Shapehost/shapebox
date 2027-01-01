//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use a signed first attempt. Only the delegated cgroup inode changes
// when the original helper is restarted.
func ins01RollbackWitnessFixture(t *testing.T, n int) (*ins01RollbackObserver, *upgradeFixture) {
	t.Helper()
	f := newUpgradeFixture(t)
	f.initial.ManifestSHA256 = hash([]byte("source manifest"))
	_, tail := interruptedUpgradeFixture(t, f, n)
	addRollbackIntent(t, tail, upgradegrant.CompletedStages()[n-1])
	var plan upgradeJournalPlan
	var keys runtimeTrustDocument
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) || decode(f.e.RuntimeTrust, &keys) != nil {
		t.Fatal("invalid fixture")
	}
	in := INS01ObservationInput{PlanSHA256: tail.Reviewed, InstallSHA256: f.b.FromReceiptSHA256, ManifestSHA256: f.b.ManifestSHA256,
		TargetSHA256: f.b.TargetAgentSHA256, IssuerHeadSHA256: hash([]byte("issuer")),
		Enrollment: INS01VMEnrollment{Node: f.a.NodeID, Generation: f.b.GenerationSHA256, Fingerprint: [32]byte{1}}}
	head := machines.UpgradeIssuerHead{InstallSHA256: in.InstallSHA256, HeadSHA256: in.IssuerHeadSHA256,
		PublicKey: keys.PublicKey, KeyID: f.a.KeyID, Sequence: 1, CanonicalBytes: 128}
	journal := &upgradeJournalSnapshot{attempts: []string{tail.Directory},
		install: map[string]string{"complete.json": "fixture", "intent.json": string(installIntentBytes(f.e.Installed))},
		records: map[string]map[string]string{tail.Directory: tail.Records}}
	restored := f.e.Generation
	restored.CgroupInode++
	return &ins01RollbackObserver{ins01ForwardObserver: ins01ForwardObserver{
		in: in, proof: tail.Proof, plan: plan, head: head, journal: journal, sequence: 11, generation: restored.SHA256()},
		sourceManifest: f.initial.ManifestSHA256, inode: restored.CgroupInode, at: f.now.Add(time.Duration(n) * time.Second)}, f
}

func TestINS01ObservationRollbackEvidence(t *testing.T) {
	for _, n := range []int{6, 7, 8, 9} {
		o, f := ins01RollbackWitnessFixture(t, n)
		now := f.now.Add(12 * time.Second)
		review := now.Add(20 * time.Second)
		e, ok := o.rollbackEvidence(now, review)
		if n == 7 || n == 9 {
			if ok || e.Rollback != nil {
				t.Fatalf("unsupported restart prefix %d", n)
			}
			continue
		}
		if !ok || e.Forward != nil || e.Rollback == nil || e.ReviewUntil != review || e.Head != o.head {
			t.Fatalf("missing evidence at %d", n)
		}
		b := e.Rollback
		prior := b.Prior
		if prior.InstallSHA256 != o.in.InstallSHA256 || prior.HeadSHA256 != prior.InstallSHA256 || !prior.PendingResolved ||
			prior.NodeID != o.proof.NodeID || prior.Attempts == nil || len(prior.Attempts) != 0 ||
			b.TargetManifest != f.a.ManifestSHA256 || b.TargetHelper != f.b.TargetAgentSHA256 ||
			b.IntentRecord != o.journal.records[o.journal.attempts[0]]["rollback_intent.json"] {
			t.Fatal("rollback history lost")
		}
		r := b.Registration
		if !r.Valid() || r.Generation != o.generation || r.SourceGeneration != f.b.GenerationSHA256 || r.Sequence != 12 ||
			r.RollbackIntentSHA256 != hash([]byte(b.IntentRecord)) || !r.Intent.Equal(f.now) || !r.RollbackIntent.Equal(o.at) ||
			r.IssuerHeadSHA256 != o.head.HeadSHA256 || r.Certificate != o.in.Enrollment.Fingerprint ||
			r.Binding.AuthorizationSHA256 != f.b.AuthorizationSHA256 || r.Binding.PlanSHA256 != o.in.PlanSHA256 ||
			r.Binding.FromReceiptSHA256 != f.b.FromReceiptSHA256 {
			t.Fatal("registration lost an independent pin")
		}
	}
}

func TestINS01ObservationRollbackRejectsDrift(t *testing.T) {
	for _, name := range []string{"writer", "floor", "foreign intent", "missing predecessor", "reopened", "failed receipt", "history",
		"wrong head", "wrong key", "source", "inode", "generation", "target", "manifest", "sequence", "expired", "future", "early", "review", "long review"} {
		t.Run(name, func(t *testing.T) {
			o, f := ins01RollbackWitnessFixture(t, 8)
			now := f.now.Add(12 * time.Second)
			review := now.Add(20 * time.Second)
			records := o.journal.records[o.journal.attempts[0]]
			switch name {
			case "writer":
				o.proof.Compat.Record.HelperStartWritesState = true
			case "floor":
				o.proof.DataFloor = f.e.Manifest.Version
			case "foreign intent":
				records["rollback_intent.json"] = records["intent.json"]
			case "missing predecessor":
				delete(records, "helper_started.json")
			case "reopened":
				records["admission_reopen_intent.json"] = records["intent.json"]
			case "failed receipt":
				records["receipt.json"] = "{}"
			case "history":
				o.journal.attempts = append(o.journal.attempts, "unexpected")
			case "wrong head":
				o.head.HeadSHA256 = hash(nil)
			case "wrong key":
				o.head.PublicKey = ""
			case "source":
				o.in.Enrollment.Generation = hash(nil)
			case "inode":
				o.inode = f.e.Generation.CgroupInode
			case "generation":
				o.generation = hash(nil)
			case "target":
				o.in.TargetSHA256 = hash(nil)
			case "manifest":
				o.in.ManifestSHA256 = hash(nil)
			case "sequence":
				o.sequence = math.MaxInt64
			case "expired":
				o.proof.CertificateExpires = now
			case "future":
				o.at = now.Add(time.Nanosecond)
			case "early":
				o.at = f.now.Add(-time.Nanosecond)
			case "review":
				review = now
			case "long review":
				review = now.Add(30*time.Second + time.Nanosecond)
			}
			e, ok := o.rollbackEvidence(now, review)
			if ok || e.Rollback != nil || e.Forward != nil {
				t.Fatal("unreviewed rollback accepted")
			}
		})
	}
}

func TestINS01ObservationRollbackGeneration(t *testing.T) {
	o, f := ins01RollbackWitnessFixture(t, 8)
	g := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, RestrictedNetwork: true}
	g.Generation.CgroupInode = o.inode
	g.SHA256 = g.Generation.SHA256()
	if !o.generationMatches(g) {
		t.Fatal("restored helper refused")
	}
	for _, name := range []string{"old inode", "wrong device", "kernel", "ready", "digest", "network"} {
		t.Run(name, func(t *testing.T) {
			changed := g
			switch name {
			case "old inode":
				changed.Generation.CgroupInode = f.e.Generation.CgroupInode
			case "wrong device":
				changed.Generation.CgroupDevice++
			case "kernel":
				changed.Generation.Kernel = "altered"
			case "ready":
				changed.Ready = true
			case "network":
				changed.RestrictedNetwork = false
			}
			changed.SHA256 = changed.Generation.SHA256()
			if name == "digest" {
				changed.SHA256 = hash(nil)
			}
			if o.generationMatches(changed) {
				t.Fatal("changed live generation accepted")
			}
		})
	}
}

func TestINS01ObservationRollbackReceipt(t *testing.T) {
	for _, n := range []int{6, 8} {
		o, f := ins01RollbackWitnessFixture(t, n)
		now := f.now.Add(12 * time.Second)
		e, ok := o.rollbackEvidence(now, now.Add(20*time.Second))
		if !ok {
			t.Fatal("registration refused")
		}
		o.registration = e.Rollback.Registration
		target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
		if !ok {
			t.Fatal("missing staged target")
		}
		from := []byte("original preflight")
		records, r := fullRollbackRecords(t, f, n, target, from)
		records["receipt.json"] = string(upgradeJSON(t, r))
		o.journal.records[o.journal.attempts[0]] = records
		o.forms.files[1] = make(map[string]upgradeBackupFile)
		o.forms.stamps[1] = make(map[string]upgradeJournalStamp)
		files := r.Evidence.Files
		for _, file := range files[:len(files)-1] {
			body := from
			if file.Path != configRoot+"/preflight.json" {
				var found bool
				body, found = InstalledFileBytes(f.e.Installed, file.Path)
				if !found {
					t.Fatal("missing restored unit")
				}
			}
			o.forms.files[1][file.Path] = upgradeBackupFile{body: string(body), mode: file.Mode}
			o.forms.stamps[1][file.Path] = upgradeJournalStamp{Dev: file.Device, Ino: file.Inode, Size: int64(len(body))}
		}
		last := files[len(files)-1]
		o.releases.target[1] = upgradeJournalStamp{Dev: last.Device, Ino: last.Inode, Size: o.plan.Binding.TargetAgentSize}
		prefix, ok := o.rollbackPrefix(o.journal)
		if !ok || len(prefix) != n+2 || prefix["receipt.json"] != "" || records["receipt.json"] == "" {
			t.Fatalf("complete rollback tail refused at %d", n)
		}
		for name, alter := range map[string]func(*ins01RollbackObserver){
			"source":     func(a *ins01RollbackObserver) { a.sourceManifest = hash(nil) },
			"target":     func(a *ins01RollbackObserver) { a.releases.target[1].Ino++ },
			"inode":      func(a *ins01RollbackObserver) { a.inode++ },
			"generation": func(a *ins01RollbackObserver) { a.registration.Generation = hash(nil) },
			"time": func(a *ins01RollbackObserver) {
				a.registration.RollbackIntent = a.registration.RollbackIntent.Add(time.Nanosecond)
			},
		} {
			other := *o
			alter(&other)
			if other.receiptMatches(records) {
				t.Fatalf("%s changed at %d", name, n)
			}
		}
		delete(o.forms.stamps[1], configRoot+"/preflight.json")
		if o.receiptMatches(records) {
			t.Fatal("missing preflight identity accepted")
		}
	}
}

func TestINS01ObservationRollbackSubmitGuard(t *testing.T) {
	o, f := ins01RollbackWitnessFixture(t, 8)
	now := f.now.Add(12 * time.Second)
	e, ok := o.rollbackEvidence(now, now.Add(20*time.Second))
	if !ok {
		t.Fatal("missing evidence")
	}
	o.registration = e.Rollback.Registration
	called := false
	submit := func(context.Context, machines.UpgradeHeartbeatEvidence) error {
		called = true
		return ErrRecoveryRequired
	}
	for _, name := range []string{"expired", "wrong direction", "changed registration"} {
		test := e
		test.ReviewUntil = time.Now().Add(10 * time.Second)
		switch name {
		case "expired":
			test.ReviewUntil = time.Now().Add(-time.Second)
		case "wrong direction":
			test.Forward = &upgradegrant.HeartbeatRegistration{}
		case "changed registration":
			other := *test.Rollback
			other.Registration.Sequence++
			test.Rollback = &other
		}
		if o.submit(context.Background(), test, submit) == nil || called {
			t.Fatal("invalid registration reached operator")
		}
	}
}
