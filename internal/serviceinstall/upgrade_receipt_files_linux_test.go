package serviceinstall

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeCompletionFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned release and unit files")
	}
	for _, name := range []string{
		"ordinary", "forwarding", "missing completion", "generation", "target digest", "target replacement",
		"unit replacement", "backup inode", "device", "mode", "owner", "group", "body", "missing stamp",
		"extra stamp", "missing live", "duplicate path", "foreign path", "missing forwarding",
	} {
		t.Run(name, func(t *testing.T) {
			const preflight = configRoot + "/preflight.json"
			helper, node := unitPath(helperUnitName), unitPath(nodeUnitName)
			paths := []string{preflight, helper}
			if name == "forwarding" || name == "missing forwarding" {
				paths = append(paths, unitPath(networkUnitName))
			}
			paths = append(paths, node)
			forms := map[string]upgradeBackupFile{}
			for _, path := range paths {
				mode := uint32(0644)
				if path == preflight {
					mode = 0600
				}
				forms[path] = upgradeBackupFile{body: path, mode: mode}
			}
			pins := pinnedUpgradeFormFixture(t, forms, forms)
			pins.forwarding = len(paths) == 4
			first, err := pins.scan(t.Context())
			journalOK(t, err)
			digest, generation := hash([]byte("agent")), hash([]byte("generation"))
			release := filepath.Join(t.TempDir(), "node-agent")
			journalOK(t, exclusive(release, []byte("agent"), 0555))
			stat := func(path string) upgradeJournalStamp {
				var st unix.Stat_t
				journalOK(t, unix.Stat(path, &st))
				return interruptedStamp(st)
			}
			target := stat(release)
			c := &upgradegrant.Completion{
				Version: 1, Class: "ii", Ready: "not_claimed",
				FromManifestSHA256: hash([]byte("old")), ToManifestSHA256: hash([]byte("new")),
				FromGenerationSHA256: hash([]byte("prior")), ToGenerationSHA256: generation,
			}
			r := upgradeJournalReceipt{
				Binding: upgradeReplayBinding{FromReceiptSHA256: hash([]byte("parent")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("grant"))},
				Stages:  upgradegrant.CompletedStages(), LastStageSHA256: hash([]byte("completed")),
				Outcome: "completed", Completion: c,
			}
			for i := range r.Stages {
				c.StageTimes = append(c.StageTimes, time.Unix(1000+int64(i), 0).UTC())
			}
			for _, path := range paths {
				pin := first.stamps[1][path]
				c.Files = append(c.Files, upgradegrant.ReceiptFile{
					Path: path, SHA256: hash([]byte(path)), Device: pin.Dev, Inode: pin.Ino, Mode: forms[path].mode,
				})
			}
			c.Files = append(c.Files, upgradegrant.ReceiptFile{
				Path: releaseRoot + "/releases/" + digest + "/node-agent", SHA256: digest,
				Device: target.Dev, Inode: target.Ino, Mode: 0555,
			})
			journalOK(t, compareCompletionFiles(r, target, first, generation, digest))
			switch name {
			case "ordinary", "forwarding":
				return
			case "missing completion":
				r.Completion = nil
			case "generation":
				generation = hash(nil)
			case "target digest":
				digest = hash(nil)
			case "target replacement":
				journalOK(t, exclusive(release+".new", []byte("agent"), 0555))
				journalOK(t, os.Rename(release+".new", release))
				target = stat(release)
			case "unit replacement":
				path := filepath.Join(pins.units.Name(), helperUnitName)
				journalOK(t, exclusive(path+".new", []byte(helper), 0644))
				journalOK(t, os.Rename(path+".new", path))
				first, err = pins.scan(t.Context())
				journalOK(t, err)
			case "backup inode":
				c.Files[1].Inode = first.stamps[0][helper].Ino
			case "device":
				c.Files[1].Device++
			case "mode":
				c.Files[1].Mode = 0600
			case "owner":
				c.Files[1].UID = UID
			case "group":
				c.Files[1].GID = GID
			case "body":
				c.Files[1].SHA256 = hash(nil)
			case "missing stamp":
				delete(first.stamps[1], helper)
			case "extra stamp":
				first.stamps[1]["other"] = target
			case "missing live":
				delete(first.files[1], node)
			case "duplicate path":
				c.Files[1] = c.Files[0]
			case "foreign path":
				c.Files[1].Path = configRoot + "/ticket"
			case "missing forwarding":
				c.Files = append(c.Files[:2], c.Files[3:]...)
			}
			if compareCompletionFiles(r, target, first, generation, digest) != ErrRecoveryRequired {
				t.Fatal("accepted inconsistent receipt")
			}
		})
	}
}
