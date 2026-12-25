package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

func TestRetainedJournalWitness(t *testing.T) {
	for _, name := range []string{"stable", "missing disclosure", "refused disclosure", "canceled disclosure", "disclosure lock lost", "disclosure owner replacement", "blocked", "different decision", "missing original", "different plan", "different DATA", "different completion", "different node", "oversize plan", "oversize decision", "mutated originals", "longer history", "first journal replacement", "first owner replacement", "journal replacement", "owner replacement", "foreign marker", "new journal", "lost witness", "mutated inputs", "lock lost", "shared lock", "different mount", "payload remounted", "payload mount unavailable"} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{forwarding: true})
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			// The standard apply fixture uses a placeholder plan file hash.
			// Build and apply with the actual original installer bytes instead.
			plan, err := json.MarshalIndent(f.ip, "", "  ")
			must(err)
			plan = append(plan, '\n')
			in := f.applyInput()
			in.InstallPlanFileSHA256 = FileSHA256(plan)
			f.plan, err = Build(t.Context(), f.env, in.Input)
			must(err)
			f.planBytes, err = Encode(f.plan)
			must(err)
			f.planSHA = FileSHA256(f.planBytes)
			in.PlanBytes, in.PlanSHA256 = f.planBytes, f.planSHA
			identity, ok := originalDataDigest(f.ip, f.plan.Host)
			if !ok {
				t.Fatal("missing original DATA identity")
			}
			originals := []retainedInstallation{{
				expected: installationObservation{NodeID: fxNodeID, Journal: f.plan.Install, DataIdentity: identity},
				plan:     plan, decision: dvJSON(t, f.decision),
			}}
			result, err := Apply(t.Context(), f.env, in)
			if err != nil || result.Status != StatusApplied || result.Receipt == nil {
				t.Fatal(result.Status, err)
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
				if name == "mutated originals" && len(originals[0].plan) > 0 {
					clear(originals[0].plan)
					clear(originals[0].decision)
					clear(originals)
				}
				held = fd
				if switched {
					return 43, nil
				}
				id, err := statxMountID(fd, entry)
				if err == nil && id == live {
					if listings == 8 && entry == payload {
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
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reviews := 0
			wantPin := pins[0]
			wantLocal := teardownproof.Installation{NodeID: fxNodeID, PlanDigest: f.plan.Install.PlanDigest,
				PlanFile: FileSHA256(plan), Intent: f.plan.Install.IntentSHA256, Complete: f.plan.Install.CompleteSHA256, DataIdentity: identity}
			var check teardownproof.RetainedDisclosureCheck = func(step context.Context, request teardownproof.RetainedRequest) bool {
				reviews++
				if step.Err() != nil || calls != 1 || request.Index != 0 || request.Count != 1 ||
					request.PlanSHA256 != wantPin.PlanSHA256 || request.ReceiptSHA256 != wantPin.ReceiptSHA256 ||
					request.Installation != wantLocal {
					t.Fatal("wrong locked disclosure input")
				}
				if other, err := serviceinstall.LockInstallData(f.host(fxData)); err == nil {
					other.Close()
					t.Fatal("DATA unlocked during disclosure check")
				}
				switch name {
				case "refused disclosure":
					return false
				case "canceled disclosure":
					cancel()
				case "disclosure lock lost":
					must(unix.Flock(held, unix.LOCK_UN))
				case "disclosure owner replacement":
					replace(f.host(r.Anchors[0].Path + "/" + AnchorOwnerName))
				}
				return true
			}
			wantCalls, wantReviews := 0, 0
			switch name {
			case "different decision":
				d := f.decision
				d.Reference += "-other"
				originals[0].decision = dvJSON(t, d)
			case "missing original":
				originals = nil
			case "different plan":
				originals[0].plan = plan[:len(plan)-1]
			case "different DATA":
				originals[0].expected.DataIdentity[0] ^= 1
			case "different completion":
				originals[0].expected.Journal.CompleteSHA256 = FileSHA256([]byte("other"))
			case "different node":
				originals[0].expected.NodeID = "other-node"
			case "oversize plan":
				originals[0].plan = make([]byte, maxConfigFile+1)
			case "oversize decision":
				originals[0].decision = make([]byte, MaxDecisionBytes+1)
			case "missing disclosure":
				check = nil
			case "refused disclosure", "canceled disclosure", "disclosure lock lost", "disclosure owner replacement":
				wantCalls, wantReviews = 1, 1
			case "blocked":
			case "longer history", "first journal replacement", "first owner replacement":
				wantCalls = 1
			default:
				wantCalls, wantReviews = 2, 1
			}
			got := w.reviewLocked(ctx, f.env, root, host, pins, o, originals, check)
			if name == "mutated originals" && originals[0].plan != nil {
				t.Fatal("first lock callback did not run")
			}
			if got != (name == "stable" || name == "mutated inputs" || name == "mutated originals") || calls != wantCalls || reviews != wantReviews {
				t.Fatal("match, challenges, disclosures", got, calls, reviews)
			}
			if (name == "payload remounted" || name == "payload mount unavailable") && listings != 8 {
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
