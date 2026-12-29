package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

func TestStopVerificationPublish(t *testing.T) {
	requireRoot(t, "retained shutdown and lifecycle publication")
	for _, name := range []string{
		"exact", "missing_key", "other_grant_key", "other_approval_key", "wrong_stop", "wrong_generation",
		"early_grant", "early_approval", "key_drift", "closed", "canceled", "expired", "cancel_intent",
		"rewrite_intent", "rewrite_terminal", "intent_readback", "terminal_readback",
		"stale_session", "lost_lock", "displaced_intent", "displaced_terminal",
		"replace_intent", "replace_prior_intent", "replace_terminal",
		"late_intent_shutdown", "late_intent_launch", "late_intent_disk",
		"late_terminal_shutdown", "late_terminal_launch", "late_terminal_disk",
		"intent_create", "intent_write", "intent_fsync", "intent_dirfsync",
		"terminal_create", "terminal_write", "terminal_fsync", "terminal_dirfsync",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The simulated clock starts in 2000. Advance before the
				// challenge so the terminal follows the fixture's 2026 start.
				time.Sleep(time.Until(observationFixture().StartedAt.Add(time.Minute)))
				f, a, guest := stopFleetBindingFixture(t, true)
				m, s, r := a.manager, a.session, a.request
				lock, jail, jailStat := m.lock, s.jailfd, a.storage.owner.jail
				check := func(err error) { t.Helper(); ownershipMust(t, err) }
				encode := func(v any) []byte {
					raw, err := json.Marshal(v)
					check(err)
					return raw
				}
				expected := m.active
				running, proof := encode(m.active), encode(a.proof)
				base := filepath.Join(m.p.Workspace, persistentJournalName, s.id)
				intent, terminal := base+".stop-intent.json", base+".stopped.json"
				signer := func() *executiongrant.Signer {
					key, err := executiongrant.GenerateKey()
					check(err)
					signer, err := executiongrant.NewSigner(key)
					check(err)
					return signer
				}
				current, other := signer(), signer()
				public := current.PublicKey()
				key := func() string { return public }
				grantSigner, approvalSigner := current, current
				grantAt, approvalAt := time.Now(), time.Now()
				stop, generation := r.StopOperationID, r.NodeGenerationSHA256
				wantReads := uint64(0)
				switch name {
				case "missing_key":
					public = ""
				case "other_grant_key":
					grantSigner = other
				case "other_approval_key":
					approvalSigner = other
				case "wrong_stop":
					stop = strings.Repeat("b", 32)
				case "wrong_generation":
					generation = strings.Repeat("b", 64)
				case "early_grant":
					grantAt = a.created.Add(-time.Millisecond)
				case "early_approval":
					approvalAt = a.created.Add(-time.Millisecond)
				default:
					wantReads = 1
				}
				grant, err := grantSigner.SignStop(r.CommandSHA256, r.NodeID, generation, r.OperationID, stop, grantAt)
				check(err)
				approval, err := approvalSigner.SignStopVerification(r, approvalAt)
				check(err)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				previous := durableHook
				defer func() { durableHook = previous }()
				var replacement *persistentSession
				var stage, readback string
				var injected, workspace, replay bool
				var completed []string
				durableHook = func(op durableOp) error {
					if replay {
						t.Fatal("replayed publication touched storage", op)
					}
					if op.Label == "stop-verification-workspace" && op.Done {
						check(op.Err)
						workspace = true
						switch name {
						case "key_drift":
							public = other.PublicKey()
						case "closed":
							m.closed = true
						case "canceled":
							cancel()
						case "expired":
							time.Sleep(executiongrant.MaxLifetime)
						}
					}
					if op.Done && op.Kind == "fsync" {
						switch op.Label {
						case "read:" + s.id + ".stop-intent.json":
							if len(completed) == 4 {
								readback = "intent_readback"
							}
						case "read:" + s.id + ".stopped.json":
							if len(completed) == 8 {
								readback = "terminal_readback"
							}
						}
					}
					switch op.Label {
					case "exclusive:" + s.id + ".stop-intent.json":
						stage = "intent"
					case "exclusive:" + s.id + ".stopped.json":
						stage = "terminal"
					case "dir:" + persistentJournalName:
						if stage == "" && op.Kind == "dirfsync" && op.Done && readback != "" && !injected {
							prefix := "late_" + strings.TrimSuffix(readback, "_readback") + "_"
							switch name {
							case prefix + "shutdown", prefix + "launch":
								check(op.Err)
								path := filepath.Join(m.p.Workspace, persistentShutdownFamily, s.id+".request.json")
								if name == prefix+"launch" {
									path = filepath.Join(m.p.Workspace, "persistent-ownership", s.id+".launched.json")
								}
								raw, err := os.ReadFile(path)
								check(err)
								check(os.WriteFile(path+".new", raw, 0600))
								check(os.Rename(path+".new", path))
								injected = true
							case prefix + "disk":
								check(op.Err)
								check(os.Chmod(filepath.Join(s.jail, "data.ext4"), 0400))
								injected = true
							}
						}
						if stage == "" && op.Kind == "dirfsync" && !op.Done && readback == name {
							injected = true
							return unix.EIO
						}
						if stage == "" || op.Kind != "dirfsync" {
							return nil
						}
					default:
						return nil
					}
					if !workspace || !m.unfinishedShutdown || m.session != s || m.lock != lock || !bytes.Equal(encode(m.active), running) {
						t.Fatal("premature lifecycle write or release", op)
					}
					step := stage + "_" + op.Kind
					if !op.Done {
						if step == name {
							injected = true
							return unix.EIO
						}
						return nil
					}
					check(op.Err)
					completed = append(completed, step)
					if op.Kind == "fsync" && name == "rewrite_"+stage {
						path := intent
						if stage == "terminal" {
							path = terminal
						}
						raw, err := os.ReadFile(path)
						check(err)
						raw[0] = ' '
						check(os.WriteFile(path, raw, 0600))
						injected = true
					}
					if step == "intent_create" && name == "cancel_intent" {
						cancel()
					}
					if op.Kind == "dirfsync" {
						// Interpose after a successful barrier, while publication
						// still owns the original session and journal descriptors.
						switch {
						case stage == "intent" && name == "stale_session":
							replacement = &persistentSession{pidfd: -1, jailfd: -1}
							m.session = replacement
							injected = true
						case stage == "intent" && name == "lost_lock":
							check(unix.Flock(int(lock.Fd()), unix.LOCK_UN))
							injected = true
						case name == "displaced_"+stage:
							dir := filepath.Dir(intent)
							check(os.Rename(dir, dir+".held"))
							check(os.Mkdir(dir, 0700))
							injected = true
						case name == "replace_"+stage || stage == "terminal" && name == "replace_prior_intent":
							// Identical bytes under a fresh inode. The earlier intent
							// must still be checked after the terminal becomes visible.
							path := intent
							if name == "replace_terminal" {
								path = terminal
							}
							raw, err := os.ReadFile(path)
							check(err)
							check(os.WriteFile(path+".new", raw, 0600))
							check(os.Rename(path+".new", path))
							injected = true
						}
						stage = ""
					}
					return nil
				}
				metrics := new(GenerationMetrics)
				_, err = metrics.Measure(ctx, "stop", func(run context.Context) (GenerationObservation, error) {
					return GenerationObservation{}, f.verifyAndPublishStopLocked(run, m, key, approval, grant)
				})
				reads := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
				for _, role := range []int{rootDiskRole, dataDiskRole} {
					if c := reads[role]; c.Count != wantReads || c.Outcomes[0] != wantReads || c.Bytes != 4*wantReads {
						t.Fatalf("unexpected source reads %d: %+v", role, c)
					}
				}
				if guest.calls != 1 || workspace != (wantReads == 1) || workspace && !a.spent {
					t.Fatal("unexpected shutdown or verification count")
				}
				success := name == "exact" || name == "cancel_intent"
				barriers := []string{"intent_create", "intent_write", "intent_fsync", "intent_dirfsync",
					"terminal_create", "terminal_write", "terminal_fsync", "terminal_dirfsync"}
				want := 0
				for i, step := range barriers {
					if name == step {
						want = i
						if !injected {
							t.Fatal("missed lifecycle fault")
						}
					}
				}
				switch name {
				case "late_intent_shutdown", "late_intent_launch", "late_intent_disk",
					"intent_readback", "rewrite_intent", "stale_session", "lost_lock", "displaced_intent", "replace_intent":
					want = 4
				case "late_terminal_shutdown", "late_terminal_launch", "late_terminal_disk",
					"terminal_readback", "rewrite_terminal", "displaced_terminal", "replace_terminal", "replace_prior_intent":
					want = 8
				}
				if want > 0 && !injected {
					t.Fatal("missed publication fault")
				}
				if name == "stale_session" {
					if replacement == nil || m.session != replacement {
						t.Fatal("publication displaced the replacement session")
					}
					// Even restoring the original pointer cannot revive the slot.
					m.session = s
				}
				if strings.HasPrefix(name, "displaced_") {
					dir := filepath.Dir(intent)
					entries, err := os.ReadDir(dir)
					check(err)
					if len(entries) != 0 {
						t.Fatal("publication followed a replacement directory")
					}
					intent = filepath.Join(dir+".held", filepath.Base(intent))
					terminal = filepath.Join(dir+".held", filepath.Base(terminal))
					raw, err := os.ReadFile(intent)
					check(err)
					if !bytes.Equal(raw, running) {
						t.Fatal("lost original lifecycle intent")
					}
					if want == 8 {
						_, err = os.Stat(terminal)
						check(err)
					}
				}
				if success {
					want = len(barriers)
				}
				if strings.Join(completed, ",") != strings.Join(barriers[:want], ",") {
					t.Fatal("wrong publication order", completed)
				}
				if success {
					check(err)
					if m.session != nil || m.lock != nil || m.unfinishedShutdown || !s.stopped || s.jailfd >= 0 ||
						!m.active.ValidObservation() || m.active.State != "stopped" || m.active.StoppedAt == nil ||
						!m.active.Evidence.CleanupVerified || !bytes.Equal(encode(m.active.Shutdown), proof) {
						t.Fatal("incorrect terminal or retained owner")
					}
					expected.State, expected.StoppedAt, expected.Shutdown = "stopped", m.active.StoppedAt, &a.proof
					expected.Evidence.CleanupVerified = true
					if !bytes.Equal(encode(m.active), encode(expected)) {
						t.Fatal("terminal changed original running status")
					}
					var st unix.Stat_t
					if unix.Fstat(jail, &st) == nil && inventorySameStat(st, jailStat) {
						t.Fatal("retained jail descriptor leaked")
					}
					for path, expected := range map[string][]byte{intent: running, terminal: encode(m.active)} {
						raw, err := os.ReadFile(path)
						check(err)
						if !bytes.Equal(raw, expected) {
							t.Fatal("durable record differs from original intent or returned terminal")
						}
					}
				} else {
					if err == nil || !m.unfinishedShutdown || m.session != s || m.lock != lock ||
						lock.Fd() == ^uintptr(0) || !bytes.Equal(encode(m.active), running) {
						t.Fatal("failed publication lost the fence")
					}
					if want == 0 {
						if _, err := os.Lstat(intent); !os.IsNotExist(err) {
							t.Fatal("unexpected intent")
						}
					}
					if want <= 4 {
						if _, err := os.Lstat(terminal); !os.IsNotExist(err) {
							t.Fatal("unexpected terminal")
						}
					}
				}
				if workspace {
					replay = true
					if !success && injected {
						// An uncertain lifecycle write cannot lead to another
						// physical cleanup, even through the manager's close path.
						if !a.storageVerified || s.Stop() != ErrRecoveryRequired || !errors.Is(m.stopLocked(), ErrRecoveryRequired) {
							t.Fatal("ambiguous publication allowed generic cleanup")
						}
						var st unix.Stat_t
						check(unix.Fstat(jail, &st))
						if !inventorySameStat(st, jailStat) || s.jailfd != jail || s.stopped || m.lock != lock ||
							!m.unfinishedShutdown || m.session != s || !bytes.Equal(encode(m.active), running) {
							t.Fatal("generic cleanup changed retained ownership")
						}
					}
					public = current.PublicKey()
					if err := f.verifyAndPublishStopLocked(t.Context(), m, key, approval, grant); err == nil || guest.calls != 1 {
						t.Fatal("replayed spent verification")
					}
				}
			})
		})
	}
}
