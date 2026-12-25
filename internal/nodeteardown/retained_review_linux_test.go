package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"golang.org/x/sys/unix"
)

func TestRetainedJournalWitness(t *testing.T) {
	for _, name := range []string{"stable", "blocked", "different decision", "longer history", "first journal replacement", "first owner replacement", "journal replacement", "owner replacement", "foreign marker", "new journal", "lost witness", "mutated inputs", "lock lost", "shared lock", "different mount", "payload remounted", "payload mount unavailable"} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{forwarding: true})
			result, err := f.apply()
			if err != nil || result.Status != StatusApplied || result.Receipt == nil {
				t.Fatal(result.Status, err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			r := *result.Receipt
			raw, err := EncodeReceipt(r)
			must(err)
			o := retainedObservation{Journals: []retainedJournal{{f.planSHA, f.planBytes, raw}}, Anchors: r.Anchors, Targets: map[string]Identity{}}
			for _, a := range r.Archived {
				o.Targets[a.To] = a.Identity
			}
			pins := []retainedPin{{f.planSHA, FileSHA256(raw)}}
			root, err := openFS(f.root, 0)
			must(err)
			defer root.close()
			oldMount := mountIDAt
			defer func() { mountIDAt = oldMount }()
			live, err := statxMountID(root.root, "")
			must(err)
			// Keep the real payload, receipt and mount listing unchanged. Model a
			// different statx result only after the last mount inventory returns.
			payload := filepath.Base(r.Archived[0].To)
			listings := 0
			mounts := f.env.Mounts
			f.env.Mounts = func() ([]string, error) {
				listings++
				return mounts()
			}
			var held int
			switched := false
			mountIDAt = func(fd int, entry string) (uint64, error) {
				held = fd
				if switched {
					return 43, nil
				}
				id, err := statxMountID(fd, entry)
				if err == nil && id == live {
					if listings == 6 && entry == payload {
						switch name {
						case "payload remounted":
							return 43, nil
						case "payload mount unavailable":
							return 0, unix.EIO
						}
					}
					return 42, nil
				}
				return id, err
			}
			pub, key, err := ed25519.GenerateKey(nil)
			must(err)
			host := f.plan.Host
			head := pins
			if name == "longer history" {
				head = append(head, retainedPin{FileSHA256([]byte("next plan")), FileSHA256([]byte("next receipt"))})
			}
			body, err := json.Marshal(retainedStatement{Host: host, Pins: head})
			must(err)
			replace := func(path string) {
				b, err := os.ReadFile(path)
				must(err)
				must(os.WriteFile(path+".tmp", b, 0600))
				must(os.Rename(path+".tmp", path))
			}
			calls := 0
			w := retainedWitness{key: pub, fetch: func(ctx context.Context, h Host, nonce [32]byte) ([]byte, []byte, error) {
				calls++
				if other, err := serviceinstall.LockInstallData(f.host(fxData)); err == nil {
					other.Close()
					t.Fatal("DATA unlocked")
				}
				if calls == 1 {
					switch name {
					case "first journal replacement":
						replace(f.host(fxData + "/" + JournalDirName + "/" + f.planSHA + "/receipt.json"))
					case "first owner replacement":
						replace(f.host(r.Anchors[0].Path + "/" + AnchorOwnerName))
					case "mutated inputs":
						clear(o.Journals[0].Plan)
						clear(o.Targets)
						clear(o.Anchors)
						clear(pins)
					}
				}
				if calls == 2 {
					switch name {
					case "lock lost":
						must(unix.Flock(held, unix.LOCK_UN))
					case "shared lock":
						must(unix.Flock(held, unix.LOCK_SH|unix.LOCK_NB))
					case "different mount":
						switched = true
					case "journal replacement":
						replace(f.host(fxData + "/" + JournalDirName + "/" + f.planSHA + "/receipt.json"))
					case "owner replacement":
						replace(f.host(r.Anchors[0].Path + "/" + AnchorOwnerName))
					case "foreign marker":
						must(os.Mkdir(f.host("/etc/"+AnchorPrefix+"other"), 0700))
					case "new journal":
						must(os.Mkdir(f.host(fxData+"/"+JournalDirName+"/unknown"), 0700))
					case "lost witness":
						return nil, nil, context.Canceled
					}
				}
				msg := append([]byte(retainedWitnessDomain), nonce[:]...)
				return body, ed25519.Sign(key, append(msg, body...)), nil
			}}
			if name == "blocked" {
				owner, err := serviceinstall.LockInstallData(f.host(fxData))
				must(err)
				defer owner.Close()
			}
			d := f.decision
			if name == "different decision" {
				d.Reference += "-other"
			}
			got := w.reviewLocked(t.Context(), f.env, root, host, pins, o, [][]byte{dvJSON(t, d)})
			wantCalls := 2
			switch name {
			case "different decision", "blocked":
				wantCalls = 0
			case "longer history", "first journal replacement", "first owner replacement":
				wantCalls = 1
			}
			if got != (name == "stable" || name == "mutated inputs") || calls != wantCalls {
				t.Fatal("match, challenges", got, calls)
			}
			if (name == "payload remounted" || name == "payload mount unavailable") && listings != 6 {
				t.Fatal("last inventory not reached", listings)
			}
			if name != "blocked" {
				lock, err := serviceinstall.LockInstallData(f.host(fxData))
				must(err)
				must(lock.Close())
			}
		})
	}
}
