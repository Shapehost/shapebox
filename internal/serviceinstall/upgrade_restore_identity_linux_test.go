package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestRestoredIdentity(t *testing.T) {
	base, saved := stoppedFixture(t, strings.Repeat("a", 32))
	base.pending = upgradegrant.Pending{Plan: hash([]byte("plan")), Authorization: hash([]byte("authorization"))}
	for _, name := range []string{
		"before", "posted", "missing", "pre_replaced", "early_post", "no_post", "in_place", "old_link",
		"wrong_sequence", "skipped", "wrong_expiry", "certificate", "node", "plan", "authorization", "ca", "server",
		"pending", "ack", "temp", "revoked", "wrong_dir", "unlocked", "closed_original", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			j := newUpgradeJournal(t, 0)
			journalOK(t, os.Chmod(j.data.Name(), 0700))
			state := filepath.Dir(j.pending)
			write := func(name string, raw []byte) {
				t.Helper()
				path := filepath.Join(state, name)
				journalOK(t, exclusive(path, raw, 0600))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			pins, next := base, saved
			raw := upgradeJSON(t, saved)
			defer clear(raw)
			write(upgradeIdentityName, raw)
			write("lock", nil)
			original, lock, err := pinReopenIdentity(ctx, j.data, pins)
			journalOK(t, err)
			defer original.close()
			journalOK(t, lock.close())
			// A running node has acquired the lock. The installer cannot
			// take it back to perform either identity comparison.
			owner, err := os.Open(filepath.Join(state, "lock"))
			journalOK(t, err)
			defer owner.Close()
			journalOK(t, unix.Flock(int(owner.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			now := time.Now().UTC()
			reg := upgradegrant.RollbackHeartbeatRegistration{
				Node: pins.node, Certificate: pins.certificate, Expires: pins.expires, Sequence: saved.Sequence + 1,
				Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("source")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("previous")), PlanSHA256: pins.pending.Plan, AuthorizationSHA256: pins.pending.Authorization},
				IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("rollback")),
				Intent: now.Add(-time.Minute), RollbackIntent: now,
			}
			path := filepath.Join(state, upgradeIdentityName)
			posted := name != "before" && name != "pre_replaced" && name != "early_post"
			next.Sequence++
			switch name {
			case "pre_replaced":
				next = saved
			case "old_link":
				journalOK(t, os.Link(path, path+".old"))
			case "wrong_sequence":
				reg.Sequence++
				next.Sequence++
			case "skipped":
				next.Sequence++
			case "wrong_expiry":
				reg.Expires = reg.Expires.Add(time.Second)
			case "certificate":
				reg.Certificate[0] ^= 1
			case "node":
				reg.Node = strings.Repeat("b", 32)
			case "plan":
				reg.Binding.PlanSHA256 = hash(nil)
			case "authorization":
				reg.Binding.AuthorizationSHA256 = hash(nil)
			case "ca":
				pins.nodeCA = nil
			case "server":
				next.Server = "https://other.example"
			case "pending":
				write(upgradeReportMarkerName, nil)
			case "ack":
				write(nodeHealthAckName, nil)
			case "temp":
				write(nodeHealthAckName+".tmp", nil)
			case "revoked":
				write("revoked.json", nil)
			case "wrong_dir":
				journalOK(t, os.Remove(path))
				journalOK(t, os.Rename(state, state+".old"))
				journalOK(t, os.Mkdir(state, 0700))
				journalOK(t, os.Chown(state, int(UID), int(GID)))
			case "unlocked":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
			case "closed_original":
				journalOK(t, original.file.Close())
			case "canceled":
				cancel()
			}
			body := upgradeJSON(t, next)
			defer clear(body)
			switch name {
			case "before", "no_post":
			case "missing":
				journalOK(t, os.Remove(path))
			case "in_place":
				journalOK(t, os.WriteFile(path, body, 0600))
			default:
				write("next", body)
				journalOK(t, os.Rename(filepath.Join(state, "next"), path))
			}
			err = checkRestoredIdentity(ctx, j.data, pins, original, reg, posted)
			if name == "before" || name == "posted" {
				journalOK(t, err)
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain rollback identity")
			}
		})
	}
}
