package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// A disposable owner separately signs a bounded permission. A read-only
// witness can still answer the inspection if the permission is absent.
func TestWriterIntentReservation(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{
		"valid", "missing", "extra byte", "read only", "other slot", "other owner", "altered signature", "different trust",
		"different grant", "different source", "different document", "different approval", "different forward", "changed key", "missing source declaration",
		"busy DATA", "busy owner", "short grace", "slot occupied", "refused owner", "lost before review", "lost in probe", "lost on close",
		"other closing digest", "lost after write", "lost after reservation", "changed after write", "expired permit",
	} {
		t.Run(name, func(t *testing.T) {
			c, next, a, in := writerCatalogBoot(t, name != "missing source declaration", boot)
			if name == "expired permit" {
				a.forward = time.Now().UTC().Add(-time.Second)
			}
			f, path := c.f, c.j.data.Name()
			before, err := scanUpgradeJournal(c.j.data, nil)
			journalOK(t, err)
			journalOK(t, c.j.data.Close())
			opt := upgradeFixtureOpt(t)
			agent := fixtureInstalledAgent(t, opt, f)
			root := ownerAttemptFixture(t, rootFixture(t))
			pin, err := pinUpgradeOwner(root)
			journalOK(t, err)
			slot := filepath.Join(root.Name(), upgradeOwnerAttemptName)
			pub, key, err := ed25519.GenerateKey(nil)
			journalOK(t, err)
			defer clear(key)
			p := writerIntentPermit{approval: a, key: [32]byte(pub), slot: intentSlotDigest(pin.dir, pin.file, pin.empty)}
			if len(p.message()) == 0 {
				t.Fatal("missing reservation message")
			}
			signature := ed25519.Sign(key, p.message())
			lost := make(chan struct{})
			end := a.forward.Add(upgradeCleanupGrace)
			if name == "short grace" {
				end = end.Add(-time.Nanosecond)
			}
			owner, stop := context.WithDeadline(t.Context(), end)
			defer stop()
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			var calls, probes int
			changed := false
			guard := func(step context.Context) error {
				if name == "refused owner" {
					return ErrRecoveryRequired
				}
				st, err := os.Stat(slot)
				if err != nil {
					return ErrRecoveryRequired
				}
				if st.Size() > 0 && !changed {
					changed = true
					switch name {
					case "lost after write":
						close(lost)
					case "changed after write":
						if os.Mkdir(filepath.Join(filepath.Dir(filepath.Dir(agent)), a.targetAgent), 0700) != nil {
							return ErrRecoveryRequired
						}
					}
				}
				return step.Err()
			}
			in.protected = func(step context.Context) error { return step.Err() }
			r := writerIntentInspection{root: root, pin: pin, lost: lost, check: guard, expected: a.commitment(), approved: a, input: in}
			r.witness = writerIntentWitness{key: pub, fetch: func(step context.Context, challenge writerIntentChallenge) (writerIntentCommitment, []byte, error) {
				calls++
				response := a.commitment()
				if calls == 1 && name == "changed key" {
					pub[0]++
				}
				if calls == 2 {
					if name == "lost on close" {
						close(lost)
					}
					if name == "other closing digest" {
						response.digest = hash([]byte("other"))
					}
				}
				return response, ed25519.Sign(key, challenge.message(response)), step.Err()
			}}
			probe := func(step context.Context) (upgradeGenesisObservation, error) {
				probes++
				if other, err := lockData(path); err == nil {
					other.Close()
					t.Fatal("DATA available")
				}
				other, err := os.Open(filepath.Join(root.Name(), upgradeOwnerLockName))
				journalOK(t, err)
				defer other.Close()
				if !pin.occupied.Load() || unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
					t.Fatal("owner lock available")
				}
				if name == "lost in probe" {
					close(lost)
				}
				o := upgradeGenesisObservation{NodeID: c.s.NodeID, RuntimeTrustSHA256: hash(f.e.RuntimeTrust), CertificateExpires: f.e.CertificateExpires, Host: f.e.Host,
					Helper: hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: f.e.Generation, SHA256: f.e.Generation.SHA256()}}
				o.Host.ObservedAt = time.Now().UTC()
				return o, step.Err()
			}
			q := writerIntentRequest{path, opt, c.w, c.s, c.prior, c.rows, next, a.forward, probe}
			original := ""
			switch name {
			case "missing":
				signature = nil
			case "extra byte":
				signature = append(signature, 0)
			case "read only":
				signature = ed25519.Sign(key, (writerIntentChallenge{nonce: [32]byte{1}}).message(r.expected))
			case "other slot":
				p.slot = hash([]byte("another empty slot"))
				signature = ed25519.Sign(key, p.message())
			case "other owner":
				_, other, err := ed25519.GenerateKey(nil)
				journalOK(t, err)
				defer clear(other)
				signature = ed25519.Sign(other, p.message())
			case "altered signature":
				signature[0]++
			case "different trust":
				in.ca[0]++
			case "different grant":
				q.next.Plan += " "
			case "different source":
				r.approved.sourceAgent = hash([]byte("different"))
				r.expected = r.approved.commitment()
			case "different document":
				q.next.Review += " "
			case "different approval":
				r.approved.operator.DocumentSHA256 = hash([]byte("another"))
				r.expected = r.approved.commitment()
			case "different forward":
				r.approved.forward = r.approved.forward.Add(-time.Second)
				r.expected = r.approved.commitment()
				q.forward = r.approved.forward
			case "busy DATA":
				d, err := lockData(path)
				journalOK(t, err)
				defer d.Close()
			case "busy owner":
				d, err := os.Open(filepath.Join(root.Name(), upgradeOwnerLockName))
				journalOK(t, err)
				defer d.Close()
				journalOK(t, unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			case "slot occupied":
				original = "previous"
				journalOK(t, os.WriteFile(slot, []byte(original), 0600))
			case "lost before review":
				close(lost)
			}
			res, err := r.reserve(ctx, owner, q, signature)
			success := name == "valid" || name == "lost after reservation"
			wrote := success || name == "lost after write" || name == "changed after write"
			if success {
				if err != nil || res.life == nil || calls != 2 || probes != 1 {
					t.Fatalf("refused exact permission (%d/%d): %v", calls, probes, err)
				}
				t.Cleanup(func() {
					if res.life.lease.held != nil {
						res.Close()
					}
				})
				scope := res.life.scope
				if scope.intent.approval != a || !pin.occupied.Load() || !res.life.lease.intact() {
					t.Fatal("missing bounded lease")
				}
				var spent func()
				if name == "valid" {
					spent = checkWriterJournalPending(t, owner, r, res)
				}
				checkIntentOnlyScope(t, owner, r, q, scope, res.life)
				if spent != nil {
					spent()
				}
				if name == "lost after reservation" {
					close(lost)
					if res.Close() != ErrRecoveryRequired {
						t.Fatal("reported success after loss")
					}
				} else {
					journalOK(t, res.Close())
					checkIntentDiagnostics(t, ctx, r, q, scope)
				}
				if res.life.lease.held != nil {
					t.Fatal("lease remained open")
				}
			} else if err != ErrRecoveryRequired || res.life != nil {
				t.Fatal("reserved with invalid permission")
			}
			switch name {
			case "valid", "lost after reservation", "lost after write", "changed after write", "missing source declaration", "other closing digest", "lost on close":
				if calls != 2 || probes != 1 {
					t.Fatalf("challenge order %d/%d", calls, probes)
				}
			case "lost in probe":
				if calls != 1 || probes != 1 {
					t.Fatal("probed after loss")
				}
			case "changed key":
				if calls != 1 || probes != 0 {
					t.Fatal("used changed witness")
				}
			default:
				if calls != 0 || probes != 0 {
					t.Fatalf("reached challenges %d/%d", calls, probes)
				}
			}
			raw, err := os.ReadFile(slot)
			journalOK(t, err)
			if wrote {
				p.signature = [64]byte(signature)
				scope, err := deriveInstalledScope(a.journal, next.Plan, next.Observation, a.forward, p)
				journalOK(t, err)
				if len(raw) == 0 || !pin.occupied.Load() || !bytes.Equal(raw, scope.ownerRecord(a.trust, pin.dir, pin.file, pin.empty)) {
					t.Fatal("durable reservation changed or lost")
				}
				if _, err := pinUpgradeOwner(root); err != ErrRecoveryRequired {
					t.Fatal("occupied slot could be reused")
				}
				if again, err := r.reserve(ctx, owner, q, signature); err != ErrRecoveryRequired || again.life != nil {
					t.Fatal("reservation replayed")
				}
			} else if string(raw) != original {
				t.Fatal("slot was modified on refusal")
			}
			if name == "busy DATA" {
				return
			}
			data, err := lockData(path)
			journalOK(t, err)
			defer data.Close()
			journalOK(t, requireNoUpgradeJournal(data))
			after, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("reservation changed the journal")
			}
		})
	}
}

func checkIntentOnlyScope(t *testing.T, owner context.Context, r writerIntentInspection, q writerIntentRequest, s upgradeLaunchScope, l *installedLifetime) {
	t.Helper()
	a := r.approved
	ticket := s.admissionTicket(a.trust)
	if !bytes.HasPrefix(ticket, []byte("shapebox/installed-intent-admission/v1\n")) || len(ticket) > 128 ||
		s.admissionTicket(hash([]byte("other trust"))) != nil || s.ownerRecord(a.trust, r.pin.dir, r.pin.empty, r.pin.file) != nil {
		t.Fatal("incorrect reservation binding")
	}
	bad := s
	bad.intent.signature[0]++
	if bad.admissionTicket(a.trust) != nil || bad.ownerRecord(a.trust, r.pin.dir, r.pin.file, r.pin.empty) != nil {
		t.Fatal("accepted altered permission")
	}
	grant := newUpgradeLaunchGrant(s, r.lost, r.check)
	if other, err := newInstalledLifetime(owner, s, grant); other != nil || err != ErrRecoveryRequired {
		t.Fatal("ordinary grant admitted a reservation")
	}
	if scope, err := installedLaunchScope(a.journal, q.next.Plan, q.next.Observation, q.forward); scope != (upgradeLaunchScope{}) || err != ErrRecoveryRequired {
		t.Fatal("full launch admitted")
	}
	child := installedChild{scope: s, path: q.path, source: q.catalog, next: q.next}
	if child.matches(l.forward, ticket, a.trust) || l.acceptsObservation(l.forward, a.journal, q.next.Plan, q.next.Observation) {
		t.Fatal("reservation admitted ordinary child")
	}
	if raw, err := l.exchangeChild(nil, []string{"forbidden"}, ticket, nil); raw != "" || err != ErrRecoveryRequired || l.started {
		t.Fatal("ordinary child exchange started")
	}
	res := writerIntentReservation{life: l}
	v := writerIntentTransport{scope: s, pin: r.pin}
	if !res.holds(l.forward, v) || res.holds(owner, v) {
		t.Fatal("reserved observation escaped its original lifetime")
	}
	wrong := v
	wrong.pin.empty.Ino++
	if res.holds(l.forward, wrong) {
		t.Fatal("reservation accepted a different empty slot")
	}
	// Failure before exec still consumes the one shared transport attempt.
	copyOf := res
	if res.exchange(nil, wrong) != ErrRecoveryRequired || !l.started || l.running ||
		copyOf.exchange(nil, v) != ErrRecoveryRequired || !l.waitedAt.IsZero() || !l.lease.intact() {
		t.Fatal("replayed, launched or retired a refused observation")
	}
	var p upgradeJournalPlan
	journalOK(t, decode([]byte(q.next.Plan), &p))
	terminal := upgradegrant.Terminal{Authorization: p.Binding.AuthorizationSHA256, Plan: a.journal, Receipt: hash(nil), Outcome: "completed"}
	if !terminal.Valid() || s.confirms(q.next.Plan, terminal) {
		t.Fatal("terminal permitted")
	}
	if _, err := s.response(q.next.Plan, string(upgradeJSON(t, terminal))); err != ErrRecoveryRequired {
		t.Fatal("terminal response permitted")
	}
}

// Use the actual signed scope and retained slot. A malformed permit or
// stale boot could otherwise hide a dispatch to the wrong reader.
func checkIntentDiagnostics(t *testing.T, ctx context.Context, r writerIntentInspection, q writerIntentRequest, s upgradeLaunchScope) {
	t.Helper()
	calls := 0
	review := occupiedUpgradeReview{
		root: r.root, pin: r.pin, scope: s, trust: r.approved.trust, lost: r.lost,
		check: func(context.Context) error {
			calls++
			return ErrRecoveryRequired
		},
	}
	// The initial intent diagnosis reaches the owner. Stop there, before
	// any custody, directory or history read.
	var archive upgradeIntentArchive
	if _, _, err := review.review(ctx, q.opt, q.issuer, q.catalog, q.prior, q.rows, q.next.Observation, archive); err != ErrRecoveryRequired || calls != 1 {
		t.Fatal("signed reservation did not reach its owner check", calls, err)
	}
	units, err := os.Open(rootFixture(t))
	journalOK(t, err)
	defer units.Close()
	config, err := os.Open(rootFixture(t))
	journalOK(t, err)
	defer config.Close()
	for _, request := range []struct {
		name       string
		opt        *os.File
		rollback   *occupiedRollback
		completed  *occupiedCompletion
		unverified *occupiedUnverified
	}{
		{"rollback", q.opt, &occupiedRollback{}, nil, nil},
		{"completion", nil, nil, &occupiedCompletion{}, nil},
		{"unverified", q.opt, nil, nil, &occupiedUnverified{units, config, q.catalog.Initial.ManifestSHA256, hash(nil)}},
	} {
		t.Run(request.name, func(t *testing.T) {
			if request.unverified != nil && !request.unverified.valid() {
				t.Fatal("invalid diagnostic fixture")
			}
			calls = 0
			_, err := review.inspectOutcome(ctx, request.opt, q.issuer, q.catalog, q.prior, q.rows, q.next.Observation, archive, request.rollback, request.completed, request.unverified)
			if err != ErrRecoveryRequired || calls != 0 {
				t.Fatal("intent-only scope reached a later diagnosis", calls, err)
			}
		})
	}
}
