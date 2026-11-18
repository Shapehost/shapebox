package checkpoint

import (
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Regression (review of M5-05): the collection writers outside the original
// seam had the same replay defect. A replayed ordinary-terminal or transition
// collection intent was acted on (payload unlinked, checkpoint directory
// fsynced) before the intent's own directory entry was durable, so a power
// loss could leave memory.bin deleted with no intent on disk. The replay now
// fsyncs the store root before any payload unlink.
func TestUnroutedCollectReplayMakesIntentDurableFirst(t *testing.T) {
	ctx := context.Background()
	type collectCase struct {
		name, fail, replay string
		setup              func(t *testing.T) func() error
	}
	ordinary := func(t *testing.T) func() error {
		s, _, m, a := ordinaryTerminalCollectionFixture(t)
		return func() error { _, e := s.CollectOrdinaryTerminal(ctx, m.CheckpointID, m.SHA256(), a); return e }
	}
	transition := func(t *testing.T) func() error {
		s, _, m, o := transitionCollectionFixture(t, "running-exit")
		return func() error { _, e := s.CollectTransition(ctx, m.CheckpointID, m.SHA256(), o.SHA256()); return e }
	}
	id := fixtureManifest().CheckpointID
	cases := []collectCase{
		{"ordinary-intent", "ordinary-publication-root:intent", "ordinary-collect-replay-root", ordinary},
		{"ordinary-receipt", "ordinary-publication-root:receipt", "ordinary-collect-replay-root", ordinary},
		{"transition-intent", "metadata-root:" + id + ".collection-intent.json", "transition-collect-replay-root", transition},
		{"transition-receipt", "metadata-root:" + id + ".collected.json", "transition-collect-replay-root", transition},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			collect := c.setup(t)
			p := &replayProbe{fail: c.fail}
			durableHook = p.hook
			defer func() { durableHook = nil }()
			if e := collect(); !errors.Is(e, unix.EIO) || !p.failed {
				t.Fatalf("collection barrier failure not reported: %v", e)
			}
			p.ops = nil
			if e := collect(); e != nil {
				t.Fatal("replay", e)
			}
			if len(p.ops) == 0 || p.ops[0] != "dirfsync "+c.replay || !strings.HasPrefix(p.ops[len(p.ops)-1], "dirfsync ") {
				t.Fatalf("replay progressed before its record was durable: %v", p.ops)
			}
		})
	}
}

// Regression (review of M5-05): RetireAfterResumeDisposals and RetireDamaged
// reported an already-renamed retirement as committed without a directory
// barrier, exactly like Retire before the M5-05 fix.
func TestUnroutedRetireReplayReportsSuccessOnlyAfterADirectoryBarrier(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(t *testing.T) func() error{
		"after-resume-disposals": func(t *testing.T) func() error {
			s, _, m, _ := storeFixture(t)
			in := &dfInputs{m: m}
			for _, step := range dfTransition[:4] {
				if _, e := dfStep(ctx, s, in, step); e != nil {
					t.Fatal(step, e)
				}
			}
			return func() error {
				_, e := s.RetireAfterResumeDisposals(ctx, m.CheckpointID, m.SHA256(), in.refs)
				return e
			}
		},
		"damaged": func(t *testing.T) func() error {
			s, _, m, ev := integrityFixture(t, MemoryFileName)
			return func() error { _, e := s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); return e }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			retire := setup(t)
			p := &replayProbe{fail: "owner-root"}
			durableHook = p.hook
			defer func() { durableHook = nil }()
			if e := retire(); !errors.Is(e, unix.EIO) || !p.failed {
				t.Fatalf("commit barrier failure not reported: %v", e)
			}
			p.ops = nil
			if e := retire(); e != nil {
				t.Fatal("replay", e)
			}
			if len(p.ops) == 0 || !strings.HasPrefix(p.ops[len(p.ops)-1], "dirfsync ") {
				t.Fatalf("replay reported success without a directory barrier: %v", p.ops)
			}
		})
	}
	// A damaged retirement replayed after its collection intent exists answers
	// from the collection metadata; it too must barrier first.
	t.Run("damaged-after-collection-intent", func(t *testing.T) {
		s, _, m, ev := integrityFixture(t, MemoryFileName)
		if _, e := s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
			t.Fatal(e)
		}
		p := &replayProbe{fail: "metadata-root:" + m.CheckpointID + ".collection-intent.json"}
		durableHook = p.hook
		defer func() { durableHook = nil }()
		if _, e := s.CollectDamaged(ctx, m.CheckpointID, m.SHA256(), ev); !errors.Is(e, unix.EIO) || !p.failed {
			t.Fatalf("intent barrier failure not reported: %v", e)
		}
		p.ops = nil
		if _, e := s.RetireDamaged(ctx, m.CheckpointID, m.SHA256(), ev); e != nil {
			t.Fatal("replay", e)
		}
		if len(p.ops) == 0 || !strings.HasPrefix(p.ops[len(p.ops)-1], "dirfsync ") {
			t.Fatalf("replay reported success without a directory barrier: %v", p.ops)
		}
	})
}
