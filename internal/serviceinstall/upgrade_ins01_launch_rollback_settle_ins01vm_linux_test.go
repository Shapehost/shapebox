//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package serviceinstall

import (
	"context"
	"database/sql"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use the same signed first-attempt fixture as the original observer.
// The only newly permitted change after release is the terminal receipt
// and its containing directory's metadata, never a new directory inode.
func TestINS01RollbackSettlementReadback(t *testing.T) {
	o, f := ins01RollbackWitnessFixture(t, 8)
	now := f.now.Add(12 * time.Second)
	e, ok := o.rollbackEvidence(now, now.Add(20*time.Second))
	if !ok {
		t.Fatal("no registration")
	}
	target, ok := upgradedPlan(f.e.Installed, f.e.Manifest)
	if !ok {
		t.Fatal("no candidate")
	}
	records, receipt := fullRollbackRecords(t, f, 8, target, []byte("original preflight"))
	raw := string(upgradeJSON(t, receipt))
	old := o.journal
	dir := old.attempts[0]
	active := ins01InstallerData + "/service-upgrade/" + dir
	path := active + "/receipt.json"
	old.stamps = map[string]upgradeJournalStamp{
		active:                {Dev: 1, Ino: 8},
		active + "/plan.json": {Dev: 1, Ino: 9},
	}
	pin := ins01RollbackReadback{e.Rollback.Registration, hash([]byte(raw)), upgradeJournalStamp{Dev: 1, Ino: 10, Size: int64(len(raw))}}
	for _, name := range []string{"same", "bytes", "inode", "stamp", "prefix", "unrelated", "directory", "plan", "missing", "extra", "foreign", "root"} {
		t.Run(name, func(t *testing.T) {
			n := *old
			n.stamps, n.records = maps.Clone(old.stamps), map[string]map[string]string{dir: maps.Clone(records)}
			n.stamps[active] = upgradeJournalStamp{Dev: 1, Ino: 8, Size: 512}
			n.stamps[path] = pin.stamp
			n.records[dir]["receipt.json"] = raw
			root, reviewed := ins01InstallerData, o.in.PlanSHA256
			switch name {
			case "bytes":
				n.records[dir]["receipt.json"] = raw[:len(raw)-1] + " "
			case "inode":
				changed := pin.stamp
				changed.Ino++
				n.stamps[path] = changed
			case "stamp":
				changed := pin.stamp
				changed.Size++
				n.stamps[path] = changed
			case "prefix":
				n.records[dir]["helper_started.json"] += " "
			case "unrelated":
				n.attempts = []string{dir, "0002-" + reviewed}
			case "directory":
				n.stamps[active] = upgradeJournalStamp{Dev: 1, Ino: 22}
			case "plan":
				delete(n.stamps, active+"/plan.json")
			case "missing":
				delete(n.records[dir], "receipt.json")
			case "extra":
				n.records[dir]["helper_verified.json"] = "extra"
			case "foreign":
				reviewed = hash(nil)
			case "root":
				root += "/other"
			}
			if pin.unchanged(root, reviewed, old, &n) != (name == "same") {
				t.Fatal("wrong continuity decision")
			}
		})
	}
}

func TestINS01RollbackSettlementRejectsRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	b := &ins01InstallerBarrier{exchange: &ins01Exchange{}, guard: &ins01StageHolders{}}
	b.used.Store(true)
	for _, result := range []error{nil, ErrRecoveryRequired, context.Canceled} {
		if b.transportExit(ctx, result) {
			t.Fatal("child result without the measured, retired selector")
		}
	}
	b.passed.Store(true)
	if b.transportExit(ctx, ErrRecoveryRequired) {
		t.Fatal("barrier alone allowed retirement")
	}
	if (&ins01LaunchSession{}).rollbackReaped(time.Now()) {
		t.Fatal("missing supervised process")
	}
	in := INS01LaunchInput{Pair: ins01RollbackReview}
	post := INS01RollbackPost{
		Observe: func(context.Context, upgradegrant.RollbackHeartbeatRegistration, bool) error {
			t.Fatal("unreviewed attempt reached observer")
			return ErrRecoveryRequired
		},
		DB: &sql.DB{},
		Audit: func(context.Context, upgradegrant.RollbackHeartbeatRegistration) (audit.RollbackAuditPins, error) {
			t.Fatal("unreviewed attempt reached audit")
			return audit.RollbackAuditPins{}, ErrRecoveryRequired
		},
		WithReads: func(context.Context, func(context.Context, INS01RollbackReads) error) error {
			t.Fatal("unreviewed attempt reached custody")
			return ErrRecoveryRequired
		},
	}
	t.Setenv("SB_INS01_ACTION", "peer-rollback-v1")
	if out, why := INS01LaunchRollback(ctx, in, post); why == "" || out != (INS01RollbackResult{}) {
		t.Fatal("missing owner produced evidence")
	}
	if out, why := INS01Launch(ctx, in); why != "launch-request" || out != (upgradegrant.Terminal{}) {
		t.Fatal("forward interface admitted rollback")
	}
}

func TestINS01RollbackSettlementAuditScope(t *testing.T) {
	id := func(s string) string { return strings.Repeat(s, 32) }
	base := audit.RollbackAuditPins{Installation: [32]byte{1}, FirstKey: [32]byte{2}, Actor: id("a"), Session: id("b"),
		Registration: id("c"), Confirmation: id("d"), Checkpoints: []audit.SignedCheckpoint{{}}}
	// The signer independently verifies the signature and actual DB rows.
	for _, name := range []string{"same", "actor", "session", "alias", "unsigned", "installation", "key"} {
		p := base
		switch name {
		case "actor":
			p.Actor = id("f")
		case "session":
			p.Session = ""
		case "alias":
			p.Registration = p.Confirmation
		case "unsigned":
			p.Checkpoints = nil
		case "installation":
			p.Installation = [32]byte{}
		case "key":
			p.FirstKey = [32]byte{}
		}
		if ins01RollbackAuditScope(p, base.Actor) != (name == "same") {
			t.Fatal("wrong detached review scope", name)
		}
	}
}
