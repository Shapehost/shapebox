package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func fixtureUpgradeSource(pub ed25519.PublicKey, key ed25519.PrivateKey, node string, reply *upgradeCurrentReply) upgradeCurrentSource {
	return upgradeCurrentSource{NodeID: node, Witness: pub, Fetch: func(_ context.Context, id string, challenge [32]byte) (upgradeCurrentReply, error) {
		if id != node {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		r := *reply
		msg := append([]byte("linux_node_service_upgrade_current/v2\x00"), challenge[:]...)
		digest := sha256.New()
		fmt.Fprintf(digest, "%x", sha256.Sum256([]byte(r.Envelope)))
		for _, raw := range r.Proofs {
			fmt.Fprintf(digest, "%x", sha256.Sum256([]byte(raw)))
		}
		r.Signature = ed25519.Sign(key, fmt.Appendf(msg, "%x", digest.Sum(nil)))
		return r, nil
	}}
}

func TestUpgradePlanCurrentSource(t *testing.T) {
	f, releases := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
	raw := string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{raw}}
	source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
	source.Initial = f.initial
	source.Releases = releases
	want := upgradeConsumption{f.b.AuthorizationSHA256: f.a.ID}
	scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		if s != snapshot {
			return nil, ErrRecoveryRequired
		}
		a, err := verify(records)
		if err != nil {
			return nil, err
		}
		return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, nil
	}
	if got, err := source.verifyScan(t.Context(), scan); err != nil || !maps.Equal(got, want) {
		t.Fatalf("current source %v %v", got, err)
	}
	for _, order := range []string{"before valid record", "after valid record", "empty history"} {
		t.Run("ignored refusal "+order, func(t *testing.T) {
			s, response := source, reply
			if order == "empty history" {
				empty := snapshot
				empty.HeadSHA256 = empty.InstallReceiptSHA256
				response = upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, empty)), Proofs: []string{}}
			}
			fetch := fixtureUpgradeSource(pub, key, f.a.NodeID, &response).Fetch
			calls := 0
			s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
				calls++
				return fetch(ctx, node, nonce)
			}
			scanned := false
			got, err := s.verifyScan(t.Context(), func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				scanned = true
				if order == "after valid record" {
					if _, err := verify(records); err != nil {
						t.Fatal("valid record refused", err)
					}
				}
				if _, err := verify(nil); !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("invalid record accepted")
				}
				// Return a plausible complete consumption map despite having
				// encountered an invalid record in this same scan.
				if order == "empty history" {
					return upgradeConsumption{}, nil
				}
				if order == "before valid record" {
					if _, err := verify(records); !errors.Is(err, ErrRecoveryRequired) {
						t.Fatal("scanner continued after a rejected record")
					}
				}
				return maps.Clone(want), nil
			})
			if !scanned || got != nil || !errors.Is(err, ErrRecoveryRequired) || calls != 1 {
				t.Fatalf("ignored callback refusal, consumed %v, err %v, witness reads %d", got, err, calls)
			}
		})
	}
	for _, lateRead := range []int{1, 2} {
		t.Run(fmt.Sprintf("deadline during witness read %d", lateRead), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Move to the exact deadline without delivering cancellation.
				// Both responses would otherwise authenticate the same valid history.
				ctx := delayedUpgradeTimer{t.Context(), time.Now().Add(time.Second)}
				s := source
				calls, scans := 0, 0
				s.Fetch = func(got context.Context, node string, c [32]byte) (upgradeCurrentReply, error) {
					calls++
					if got != ctx {
						t.Fatal("review context lost")
					}
					signed, err := source.Fetch(got, node, c)
					if calls == lateRead {
						time.Sleep(time.Second)
					}
					return signed, err
				}
				got, err := s.verifyScan(ctx, func(snapshot upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
					scans++
					return scan(snapshot, verify)
				})
				if ctx.Err() != nil || got != nil || !errors.Is(err, ErrRecoveryRequired) || calls != lateRead || scans != lateRead-1 {
					t.Fatalf("late witness result %v, err %v, calls %d, scans %d", got, err, calls, scans)
				}
			})
		})
	}
	t.Run("deadline during scan", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx := delayedUpgradeTimer{t.Context(), time.Now().Add(time.Second)}
			scanned := false
			got, err := source.verifyScan(ctx, func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
				scanned = true
				time.Sleep(time.Second)
				_, err := verify(records)
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatal("late scan verified a historical record", err)
				}
				return nil, err
			})
			if !scanned || got != nil || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("expired scan result", got, err)
			}
		})
	})
	t.Run("disconnected terminal receipt", func(t *testing.T) {
		other := snapshot
		other.HeadSHA256 = hash([]byte("unrelated terminal receipt"))
		signed := reply
		signed.Envelope = string(signUpgradeSnapshot(t, key, other))
		s := source
		s.Fetch = fixtureUpgradeSource(pub, key, f.a.NodeID, &signed).Fetch
		got, err := s.verifyScan(t.Context(), func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
			// Supply the correct consumed set but omit the scanner's own
			// terminal digest comparison.
			_, err := verify(records)
			return want, err
		})
		if got != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted disconnected terminal receipt", err)
		}
	})
	refuse := func(t *testing.T, s upgradeCurrentSource) {
		t.Helper()
		if got, err := s.verifyScan(t.Context(), scan); got != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("accepted source %v %v", got, err)
		}
	}
	for _, name := range []string{
		"cached signature", "changed proof", "missing proof", "extra proof",
		"expired proof", "noncanonical proof", "invented consumption", "wrong witness",
		"unavailable", "stale second signature", "replaced history", "advanced head", "second unavailable",
	} {
		t.Run(name, func(t *testing.T) {
			s := source
			calls := 0
			var cached upgradeCurrentReply
			s.Fetch = func(ctx context.Context, node string, c [32]byte) (upgradeCurrentReply, error) {
				calls++
				r := reply
				switch name {
				case "cached signature":
					return source.Fetch(ctx, node, [32]byte{})
				case "changed proof":
					signed, err := source.Fetch(ctx, node, c)
					signed.Proofs = []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now.Add(time.Second)}))}
					return signed, err
				case "missing proof":
					r.Proofs = []string{}
				case "extra proof":
					r.Proofs = []string{raw, raw}
				case "expired proof":
					r.Proofs = []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.a.ExpiresAt}))}
				case "noncanonical proof":
					r.Proofs = []string{raw + "\n"}
				case "invented consumption":
					e := f.e
					e.Consumed = upgradeConsumption{hash(nil): f.a.ID}
					r.Proofs = []string{string(upgradeJSON(t, upgradeHistoricalProof{e, f.now}))}
				case "wrong witness":
					return fixtureUpgradeSource(pub, f.key, node, &r).Fetch(ctx, node, c)
				case "unavailable":
					return upgradeCurrentReply{}, ErrRecoveryRequired
				case "stale second signature":
					if calls == 2 {
						return cached, nil
					}
				case "replaced history":
					if calls == 2 {
						r.Proofs = []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now.Add(time.Second)}))}
					}
				case "advanced head":
					if calls == 2 {
						next := snapshot
						next.HeadSHA256 = hash(nil)
						r.Envelope = string(signUpgradeSnapshot(t, key, next))
					}
				case "second unavailable":
					if calls == 2 {
						return upgradeCurrentReply{}, ErrRecoveryRequired
					}
				}
				signed, err := fixtureUpgradeSource(pub, key, node, &r).Fetch(ctx, node, c)
				cached = signed
				return signed, err
			}
			refuse(t, s)
		})
	}
}

func TestUpgradePlanCurrentSourceOwnsProofBytes(t *testing.T) {
	f, releases := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
	raw := string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.a.ExpiresAt}))
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{raw}}
	source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
	source.Initial = f.initial
	source.Releases = releases
	got, err := source.verifyScan(t.Context(), func(_ upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		// Simulate reuse of the fetcher's buffer after the source signature check.
		reply.Proofs[0] = string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))
		defer func() { reply.Proofs[0] = raw }()
		a, err := verify(records)
		return upgradeConsumption{a.Intent.AuthorizationSHA256: a.AuthorizationID}, err
	})
	if got != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("accepted unsigned replacement %v %v", got, err)
	}
}

func TestUpgradePlanCurrentSourceHistoryOrder(t *testing.T) {
	f, releases := archivedUpgradeFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
	reply := upgradeCurrentReply{Proofs: []string{}}
	source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
	source.Initial = f.initial
	source.Releases = releases
	var journal []map[string]string
	scan := func(s upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
		h := upgradeReplayHistory{InstallReceiptSHA256: s.InstallReceiptSHA256, PendingResolved: true, Attempts: []upgradeReplayAttempt{}}
		for i, records := range journal {
			a, err := verify(records)
			if err != nil {
				return nil, err
			}
			a.Sequence = i + 1
			a.DirectoryPlanSHA256 = hash([]byte(records["plan.json"]))
			a.ReceiptSHA256 = hash([]byte(records["receipt.json"]))
			h.Attempts = append(h.Attempts, a)
		}
		return consumedUpgradeAuthorizations(h, s.HeadSHA256)
	}
	check := func() {
		t.Helper()
		reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
		if got, err := source.verifyScan(t.Context(), scan); err != nil || got == nil || !maps.Equal(got, f.e.Consumed) {
			t.Fatalf("history length %d returned %v %v", len(journal), got, err)
		}
		responder := fixtureCurrentResponder(source, key, &reply, scan)
		reader := source
		reader.Fetch = responder.reply
		if got, err := reader.verifyScan(t.Context(), scan); err != nil || got == nil || !maps.Equal(got, f.e.Consumed) {
			t.Fatalf("responder history length %d returned %v %v", len(journal), got, err)
		}
	}
	check()
	for i, attempt := range upgradeRetryFixture() {
		f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = snapshot.HeadSHA256, snapshot.HeadSHA256
		f.a.ID = fmt.Sprintf("%032x", i+1)
		records := upgradeRecords(t, f, attempt)
		journal = append(journal, records)
		reply.Proofs = append(reply.Proofs, string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now})))
		f.e.Consumed[f.b.AuthorizationSHA256] = f.a.ID
		snapshot.HeadSHA256 = hash([]byte(records["receipt.json"]))
		check()
	}
	reply.Proofs[0], reply.Proofs[1] = reply.Proofs[1], reply.Proofs[0]
	if got, err := source.verifyScan(t.Context(), scan); got != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("accepted reordered proofs %v %v", got, err)
	}
	// Even a matching external digest cannot legitimize reordered proofs.
	responder := fixtureCurrentResponder(source, key, &reply, scan)
	responder.sign = func(context.Context, []byte) ([]byte, error) {
		t.Fatal("signed reordered proofs")
		return nil, ErrRecoveryRequired
	}
	requireCurrentRefusal(t, t.Context(), responder, source.NodeID, [32]byte{1})
}

func TestUpgradePlanCurrentSourceBounds(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("x", 128<<10)
	proofs := make([]string, 129)
	for i := range proofs {
		proofs[i] = large
	}
	for _, bad := range [][]string{nil, {""}, {large + "x"}, make([]string, 1025), proofs} {
		reply := upgradeCurrentReply{Envelope: "snapshot", Proofs: bad}
		source := fixtureUpgradeSource(pub, key, strings.Repeat("a", 32), &reply)
		if _, digest, err := source.current(t.Context()); digest != "" || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("accepted invalid proof bounds, count %d", len(bad))
		}
	}
}

// A same-target retry can pass offline review only if the previous
// rollback has no durable staging record.
func upgradeRetryFixture() []upgradeReplayAttempt {
	attempts := upgradeReplayFixture().Attempts
	attempts[0].Stages = []string{"intent"}
	return attempts
}

func nextUpgradeFixture(t *testing.T, f *upgradeFixture) upgradeProposal {
	t.Helper()
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("invalid fixture authorization")
	}
	plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
	return upgradeProposal{Plan: string(upgradeJSON(t, plan)), Observation: string(upgradeJSON(t, f.e)), Clock: func() time.Time { return f.now }}
}

func pinUpgradeHelperPolicy(f *upgradeFixture) {
	p := f.e.Installed
	policy := retirementFixture().Config.ResumeRetirementPolicy
	policy.HistoricalHelperSHA256, policy.HistoricalHelperPath = p.Agent.SHA256, installedAgentPath(p)
	p.Config.ResumeRetirementPolicy = policy
	f.e.Installed = sealFixture(p)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
}

func TestUpgradePlanNextProposal(t *testing.T) {
	for _, name := range []string{"initial", "disconnected empty head", "helper bound policy", "foreign receipt", "foreign plan", "security floor", "invented consumption", "wrong publisher", "missing archive", "changed head", "expired during refresh", "ambiguous plan", "ambiguous observation", "unverified review", "missing clock"} {
		t.Run(name, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			if name == "helper bound policy" {
				pinUpgradeHelperPolicy(f)
				initialUpgradeFixture(t, f, catalog)
			}
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, f.b.FromReceiptSHA256}
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{}}
			source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
			source.Initial, source.Releases = f.initial, catalog
			switch name {
			case "disconnected empty head":
				snapshot.HeadSHA256 = hash([]byte("unrelated receipt"))
				reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
				f.b.FromReceiptSHA256, f.e.HeadReceiptSHA256 = snapshot.HeadSHA256, snapshot.HeadSHA256
			case "foreign receipt":
				f.b.FromReceiptSHA256 = hash(nil)
				f.e.HeadReceiptSHA256 = f.b.FromReceiptSHA256
			case "foreign plan":
				f.e.Installed.ServerCA.SHA256 = hash(nil)
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
			case "security floor":
				*f.e.SecurityFloor = 0
			case "invented consumption":
				f.e.Consumed[hash(nil)] = strings.Repeat("3", 32)
			case "wrong publisher":
				_, other := archiveUpgradeWithKey(t, f, "new", key)
				source.Releases[f.b.ManifestSHA256] = other[f.b.ManifestSHA256]
			case "missing archive":
				delete(source.Releases, f.b.ManifestSHA256)
			}
			// Each proposed grant independently passes the single-attempt gate.
			f.check(t, f.sign(t), nil)
			next := nextUpgradeFixture(t, f)
			switch name {
			case "ambiguous plan":
				next.Plan += " "
			case "ambiguous observation":
				next.Observation += " "
			case "unverified review":
				next.Review = "{}"
			case "missing clock":
				next.Clock = nil
			}
			fetch := source.Fetch
			calls := 0
			source.Fetch = func(ctx context.Context, node string, challenge [32]byte) (upgradeCurrentReply, error) {
				calls++
				if calls == 2 {
					switch name {
					case "expired during refresh":
						f.now = f.a.ExpiresAt
					case "changed head":
						snapshot.HeadSHA256 = hash(nil)
						reply.Envelope = string(signUpgradeSnapshot(t, key, snapshot))
					}
				}
				return fetch(ctx, node, challenge)
			}
			used, err := source.verifyHistory(t.Context(), func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
				return upgradeConsumption{}, nil
			}, &next)
			if name == "initial" {
				if err != nil || used == nil || len(used) != 0 || calls != 2 {
					t.Fatal("valid proposal refused or consumed", err)
				}
			} else if err == nil || used != nil {
				t.Fatal("accepted invalid proposal")
			}
			if name == "helper bound policy" && !errors.Is(err, errUpgradeTarget) {
				t.Fatal("unrepresentable transition", err)
			}
			if name == "expired during refresh" && !errors.Is(err, errUpgradeAuthority) {
				t.Fatal("missing expiration refusal", err)
			}
		})
	}
}

func TestUpgradeWitnessCancellation(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	reply := upgradeCurrentReply{Envelope: "snapshot", Proofs: []string{}}
	source := fixtureUpgradeSource(pub, key, strings.Repeat("a", 32), &reply)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	sign := source.Fetch
	source.Fetch = func(got context.Context, node string, c [32]byte) (upgradeCurrentReply, error) {
		calls++
		if got != ctx {
			t.Fatal("witness did not receive caller context")
		}
		signed, err := sign(got, node, c)
		cancel()
		return signed, err
	}
	for range 2 {
		if r, d, err := source.current(ctx); !errors.Is(err, ErrRecoveryRequired) || d != "" || r.Envelope != "" {
			t.Fatal("canceled witness returned evidence")
		}
	}
	if calls != 1 {
		t.Fatalf("got %d fetches, expected one", calls)
	}
}

type delayedUpgradeTimer struct {
	context.Context
	deadline time.Time
}

func (ctx delayedUpgradeTimer) Deadline() (time.Time, bool) { return ctx.deadline, true }
