package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUpgradeReportMarker(t *testing.T) {
	f := newUpgradeFixture(t)
	inv := upgradeInventory{NodeID: f.a.NodeID, History: map[string]upgradeHistoricalProof{f.b.FromReceiptSHA256: {f.e, f.now}}}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	auth := f.sign(t)
	receipt := records["receipt.json"]
	head := hash([]byte(receipt))
	pending := `{"authorization_sha256":"` + hash(auth) + `","plan_sha256":"` + hash([]byte(records["plan.json"])) + `"}`
	raw := strings.TrimSuffix(pending, "}") + `,"receipt_sha256":"` + head + `","outcome":"completed"}`
	for _, name := range []string{
		"stable", "maximum", "missing", "pending", "pending capability", "torn", "unknown", "foreign", "oversize", "loose mode",
		"wrong owner", "wrong group", "hard link", "symlink", "fifo", "state link", "loose state", "foreign state", "loose DATA",
		"replaced", "state replaced", "removed", "mode drift", "owner drift", "new link", "changed bytes", "capability drift",
		"unlocked DATA", "shared DATA", "detached DATA", "lock lost",
		"failed review", "wrong receipt", "wrong binding", "canceled", "deadline",
	} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			root := j.data.Name()
			journalOK(t, os.Chmod(root, 0700))
			state := root + "/service-agent"
			write := func(data string) {
				journalOK(t, os.WriteFile(j.pending, []byte(data), 0400))
				journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			capability := []byte(raw)
			content := raw
			reviewed := receipt
			switch name {
			case "maximum":
				content += strings.Repeat(" ", (16<<10)-len(raw))
			case "pending":
				content = pending
			case "pending capability":
				capability = []byte(pending)
			case "torn":
				content = raw[:len(raw)-1]
			case "unknown":
				content = `{"unknown":"other",` + raw[1:]
			case "foreign":
				content = strings.Replace(raw, head, hash(nil), 1)
			case "oversize":
				content += strings.Repeat(" ", (16<<10)-len(raw)+1)
			case "wrong binding":
				reviewed = strings.Replace(receipt, hash(auth), hash(nil), 1)
				content = strings.Replace(raw, head, hash([]byte(reviewed)), 1)
				capability = []byte(content)
			case "deadline":
				ctx = delayedUpgradeTimer{ctx, time.Now().Add(100 * time.Millisecond)}
			}
			if name != "missing" {
				write(content)
			}
			switch name {
			case "loose mode":
				journalOK(t, os.Chmod(j.pending, 0600))
			case "wrong owner":
				journalOK(t, os.Chown(j.pending, 0, int(GID)))
			case "wrong group":
				journalOK(t, os.Chown(j.pending, int(UID), 0))
			case "hard link":
				journalOK(t, os.Link(j.pending, root+"/alias"))
			case "symlink":
				journalOK(t, os.Rename(j.pending, state+"/saved"))
				journalOK(t, os.Symlink("saved", j.pending))
			case "fifo":
				journalOK(t, os.Remove(j.pending))
				journalOK(t, unix.Mkfifo(j.pending, 0400))
				journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
			case "state link":
				journalOK(t, os.Rename(state, root+"/old"))
				journalOK(t, os.Symlink("old", state))
			case "loose state":
				journalOK(t, os.Chmod(state, 0750))
			case "foreign state":
				journalOK(t, os.Chown(state, 0, 0))
			case "unlocked DATA":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
			case "shared DATA":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_SH))
			case "loose DATA":
				journalOK(t, os.Chmod(root, 0755))
			}
			calls := 0
			err := verifyUpgradeReportMarker(ctx, j.data, capability, func(c context.Context, report upgradeReport) (string, error) {
				calls++
				if d, ok := c.Deadline(); !ok || time.Until(d) > 30*time.Second || report.Authorization != hash(auth) {
					t.Fatal("review scope")
				}
				switch name {
				case "lock lost":
					journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
				case "detached DATA":
					journalOK(t, os.Rename(root, root+".moved"))
					t.Cleanup(func() { journalOK(t, os.Rename(root+".moved", root)) })
					journalOK(t, os.Mkdir(root, 0700))
					t.Cleanup(func() { journalOK(t, os.Remove(root)) })
				case "replaced":
					journalOK(t, os.Remove(j.pending))
					write(content)
				case "state replaced":
					journalOK(t, os.Rename(state, root+"/old"))
					journalOK(t, os.Mkdir(state, 0700))
					journalOK(t, os.Chown(state, int(UID), int(GID)))
					journalOK(t, os.Rename(root+"/old/"+upgradeReportMarkerName, j.pending))
				case "removed":
					journalOK(t, os.Remove(j.pending))
				case "mode drift":
					journalOK(t, os.Chmod(j.pending, 0600))
				case "owner drift":
					journalOK(t, os.Chown(j.pending, 0, 0))
				case "new link":
					journalOK(t, os.Link(j.pending, root+"/alias"))
				case "changed bytes":
					write(" " + content)
				case "capability drift":
					clear(capability)
				case "failed review":
					return reviewed, ErrRecoveryRequired
				case "wrong receipt":
					return reviewed + " ", nil
				case "canceled":
					cancel()
				case "deadline":
					time.Sleep(110 * time.Millisecond)
				case "stable", "maximum":
					return reviewed, inv.compareUpgradeReport(capability, inv.NodeID, head, auth, records)
				}
				return reviewed, nil
			})
			switch name {
			case "stable", "maximum":
				journalOK(t, err)
				got, err := os.ReadFile(j.pending)
				if err != nil || !bytes.Equal(got, []byte(content)) || calls != 1 {
					t.Fatal("marker modified or verification skipped")
				}
				j.refuse(t) // A matching terminal marker still blocks planning.
				return
			case "lock lost", "detached DATA", "replaced", "state replaced", "removed", "mode drift", "owner drift", "new link", "changed bytes",
				"capability drift", "failed review", "wrong receipt", "wrong binding", "canceled", "deadline":
				if calls != 1 {
					t.Fatal("missing review")
				}
			default:
				if calls != 0 {
					t.Fatal("reviewed unsafe marker")
				}
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("wanted refusal", err)
			}
		})
	}
}
