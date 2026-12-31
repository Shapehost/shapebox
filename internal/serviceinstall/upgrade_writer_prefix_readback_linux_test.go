package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Real locks, signed catalogs, occupied slot and separate in-memory TLS
// peers. No installed service paths, live owners or launchers.
func TestWriterPrefixReadback(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{
		"staged", "admission_closed", "other stage", "other key", "missing declaration", "modified review",
		"other issuer", "other slot", "wrong prefix", "stale approval", "replayed response", "wrong closing proof", "lost owner",
		"bad target", "bad originals", "broken link", "late backup", "late pending", "late stage", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			root := ownerAttemptFixture(t, rootFixture(t))
			pin, err := pinUpgradeOwner(root)
			journalOK(t, err)
			fd, err := lockUpgradeServiceOwner(root, pin)
			journalOK(t, err)
			defer unix.Close(fd)
			c, next, approved, in := writerCatalogBoot(t, name != "missing declaration", boot)
			data := c.j.data
			pub, key, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			defer clear(key)
			p := writerIntentPermit{approval: approved, key: [32]byte(pub), slot: intentSlotDigest(pin.dir, pin.file, pin.empty)}
			copy(p.signature[:], ed25519.Sign(key, p.message()))
			s, err := deriveInstalledScope(approved.journal, next.Plan, next.Observation, approved.forward, p)
			journalOK(t, err)
			raw := s.ownerRecord(approved.trust, pin.dir, pin.file, pin.empty)
			journalOK(t, os.WriteFile(filepath.Join(root.Name(), upgradeOwnerAttemptName), raw, 0600))
			stamp, ok := readOwnerAttempt(root, string(raw))
			if !ok || stamp.Ino != pin.empty.Ino || len(raw) == 0 {
				t.Fatal("invalid fixture owner")
			}
			slot := ownerAttempt{stamp: stamp, raw: string(raw)}
			intact := func() bool { return ownerSlotIntact(root, fd, pin.dir, pin.file, slot) }
			stage := "staged"
			if name == "admission_closed" || name == "other stage" {
				stage = "admission_closed"
			}
			tail := writeInterruptedPrefix(t, c, stage)
			if name == "broken link" {
				var record upgradeJournalStage
				journalOK(t, decode([]byte(tail.Records["staged.json"]), &record))
				record.PreviousSHA256 = hash([]byte("other intent"))
				path := filepath.Join(data.Name(), "service-upgrade", tail.Directory, "staged.json")
				journalOK(t, os.WriteFile(path, upgradeJSON(t, record), 0600))
			}
			journalOK(t, os.Mkdir(filepath.Join(data.Name(), terminalStageName), 0700))
			opt := upgradeFixtureOpt(t)
			installed := fixtureInstalledAgent(t, opt, c.f)
			target := filepath.Join(filepath.Dir(filepath.Dir(installed)), approved.targetAgent)
			upgradeFixtureReleaseDir(t, target)
			body := "new"
			if name == "bad target" {
				body = "bad"
			}
			journalOK(t, exclusive(filepath.Join(target, "node-agent"), []byte(body), 0555))
			plan := c.f.e.Installed
			const preflight = configRoot + "/preflight.json"
			config, err := DeriveTeardownFile(plan, preflight, []byte(c.f.initial.HelperPreflight))
			journalOK(t, err)
			original := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: plan.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: plan.NodeUnit, mode: 0644},
				preflight:                {body: string(config), mode: 0600},
			}
			if name == "bad originals" {
				original[preflight] = upgradeBackupFile{body: "{}", mode: 0600}
			}
			files := pinnedUpgradeFormFixture(t, nil, original)
			backup := filepath.Join(data.Name(), upgradeBackupRootName, s.reviewed)
			journalOK(t, os.MkdirAll(backup, 0700))
			for path, file := range original {
				journalOK(t, exclusive(filepath.Join(backup, filepath.Base(path)), []byte(file.body), os.FileMode(file.mode)))
			}
			in.roots = observationRoots{opt: opt, units: files.units, config: files.config}
			in.protected = func(step context.Context) error { return step.Err() }
			held, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
			journalOK(t, err)
			defer held.close()
			writer, reader, _ := intentArchiveFixture(t, s.node, s.reviewed, false)
			writer.owner, reader.owner = slot.commitment(), slot.commitment()
			admission := hash(s.admissionTicket(approved.trust))
			historical := string(upgradeJSON(t, tail.Proof))
			journalOK(t, writer.retain(ctx, s, admission, tail.Proof.IntentTime, historical, (*os.File).Sync))
			d := writerPrefixReadback{stage: stage, owner: p.key}
			before, err := d.snapshot(ctx, data, in.roots, s, reader.dir, false)
			journalOK(t, err)
			// Retain the expected comparison before the reader runs. Neither
			// challenge supplies the digest or an instruction to the signer.
			digest := before.digest(stage, slot.commitment(), admission, historical, held.stamp)
			switch name {
			case "other stage":
				d.stage = "staged"
			case "stale approval":
				s.intent.signature[0]++
			case "other key":
				d.owner[0]++
			case "other issuer":
				in.rows[0] += " "
			case "modified review":
				next.Review += " "
			case "other slot":
				reader.owner = hash([]byte("other slot"))
			case "wrong prefix":
				digest = hash([]byte("unrelated prefix"))
			}
			var calls, opens int
			var first []byte
			d.fetch = func(step context.Context, q writerPrefixChallenge) ([]byte, error) {
				calls++
				sig := ed25519.Sign(key, q.message(digest))
				if calls == 1 {
					first = sig
				} else {
					switch name {
					case "replayed response":
						return first, nil
					case "wrong closing proof":
						sig[0]++
					case "lost owner":
						journalOK(t, unix.Flock(fd, unix.LOCK_UN))
					case "canceled":
						cancel()
					}
				}
				return sig, nil
			}
			open := reader.pin.Open
			reader.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
				opens++
				if opens == 4 {
					switch name {
					case "late backup":
						path := filepath.Join(backup, "preflight.json")
						journalOK(t, exclusive(path+".new", config, 0600))
						journalOK(t, os.Rename(path+".new", path))
					case "late pending":
						journalOK(t, exclusive(c.j.pending, []byte("{"), 0600))
					case "late stage":
						path := filepath.Join(data.Name(), "service-upgrade", tail.Directory, "admission_closed.json")
						journalOK(t, exclusive(path, []byte("{"), 0600))
					}
				}
				return open(step)
			}
			err = d.compare(ctx, held, s, in, next, reader, intact)
			if name != "staged" && name != "admission_closed" {
				if err != ErrRecoveryRequired {
					t.Fatal("unsafe readback")
				}
				switch name {
				case "other stage", "other key", "stale approval", "modified review", "other issuer":
					if calls != 0 || opens != 0 || *c.reads != 0 {
						t.Fatal("contacted a witness for an invalid review")
					}
				case "wrong closing proof", "lost owner", "replayed response", "canceled":
					if calls != 2 || opens != 2 {
						t.Fatal("did not stop at the second owner response")
					}
				}
				if (name == "late backup" || name == "late pending" || name == "late stage") && opens != 4 {
					t.Fatal("fault injection not reached")
				}
				return
			}
			journalOK(t, err)
			after, err := d.snapshot(ctx, data, in.roots, s, reader.dir, false)
			journalOK(t, err)
			if calls != 2 || opens != 4 || *c.reads != 4 || !intact() || !reflect.DeepEqual(before, after) ||
				s.allowsReadback(upgradeInspectAdmission, true) {
				t.Fatal("incomplete diagnosis or ordinary authority changed")
			}
		})
	}
}
