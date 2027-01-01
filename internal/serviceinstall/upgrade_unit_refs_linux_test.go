//go:build linux

package serviceinstall

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// This fake never touches the host's system bus.
type unitRefBusStub struct {
	manager  string
	fail     string
	calls    []string
	closes   int
	closed   bool
	changeOn string
	after    func(string)
}

func (b *unitRefBusStub) step(ctx context.Context, op string) error {
	deadline, ok := ctx.Deadline()
	if !ok || upgradeReviewExpired(ctx) || time.Until(deadline) > upgradeBusTimeout || b.closed {
		panic("unbounded, expired, or closed")
	}
	b.calls = append(b.calls, op)
	if b.after != nil {
		b.after(op)
	}
	if b.changeOn == op {
		b.manager = ":1.9"
	}
	if b.fail == op {
		return ErrRecoveryRequired
	}
	return nil
}

func (b *unitRefBusStub) open(ctx context.Context) (upgradeUnitBus, error) {
	if err := b.step(ctx, "open"); err != nil {
		return nil, err
	}
	return b, nil
}
func (b *unitRefBusStub) owner(ctx context.Context) (string, error) {
	err := b.step(ctx, "owner")
	return b.manager, err
}
func (b *unitRefBusStub) reference(ctx context.Context, owner, unit string, acquire bool) error {
	if owner != ":1.1" {
		panic("sent to new owner")
	}
	op := "-"
	if acquire {
		op = "+"
	}
	return b.step(ctx, op+unit)
}
func (b *unitRefBusStub) close() error {
	b.closes++
	b.closed = true
	if b.fail == "close" {
		return ErrRecoveryRequired
	}
	return nil
}
func TestUpgradeUnitReferences(t *testing.T) {
	ctx := context.Background()
	const addNode = "+shapebox-node.service"
	const addHelper = "+shapebox-helper.service"
	const dropNode = "-shapebox-node.service"
	const dropHelper = "-shapebox-helper.service"

	t.Run("retain on one sender until final check", func(t *testing.T) {
		b := &unitRefBusStub{manager: ":1.1"}
		acquire, cancel := context.WithTimeout(ctx, time.Second)
		refs, err := holdUpgradeUnits(acquire, b.open)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if refs.check(ctx) != nil || refs.check(ctx) != nil || refs.release() != nil {
			t.Fatal("complete reference pair rejected")
		}
		expect := []string{"open", "owner", addNode, "owner", addHelper, "owner", "owner", "owner", "owner", dropHelper, "owner", dropNode, "owner"}
		if b.closes != 1 || !reflect.DeepEqual(b.calls, expect) {
			t.Fatalf("calls %v, closes %d", b.calls, b.closes)
		}
		if refs.check(ctx) == nil || refs.release() == nil || b.closes != 1 || !reflect.DeepEqual(b.calls, expect) {
			t.Fatal("reused closed sender")
		}
	})

	t.Run("partial unwind", func(t *testing.T) {
		for _, c := range []struct {
			fail   string
			calls  []string
			closes int
		}{
			{"open", []string{"open"}, 0},
			{"owner", []string{"open", "owner"}, 1},
			{addNode, []string{"open", "owner", addNode}, 1},
			{addHelper, []string{"open", "owner", addNode, "owner", addHelper, "owner", dropNode}, 1},
		} {
			b := &unitRefBusStub{manager: ":1.1", fail: c.fail}
			if r, err := holdUpgradeUnits(ctx, b.open); r != nil || err == nil || b.closes != c.closes || !reflect.DeepEqual(b.calls, c.calls) {
				t.Fatalf("failure at %s, calls %v, closes %d", c.fail, b.calls, b.closes)
			}
		}
	})

	t.Run("cancel without renewing acquisition", func(t *testing.T) {
		step, cancel := context.WithCancel(ctx)
		defer cancel()
		b := &unitRefBusStub{manager: ":1.1", after: func(s string) {
			if s == addNode {
				cancel()
			}
		}}
		if r, err := holdUpgradeUnits(step, b.open); r != nil || err == nil || b.closes != 1 || !reflect.DeepEqual(b.calls, []string{"open", "owner", addNode, "owner", dropNode}) {
			t.Fatalf("calls after cancellation %v", b.calls)
		}
		if r, err := holdUpgradeUnits(step, b.open); r != nil || err == nil || b.closes != 1 {
			t.Fatal("accepted canceled caller")
		}
	})

	t.Run("replacement during acquisition", func(t *testing.T) {
		b := &unitRefBusStub{manager: ":1.1", changeOn: addNode}
		if r, err := holdUpgradeUnits(ctx, b.open); r != nil || err == nil || b.closes != 1 || !reflect.DeepEqual(b.calls, []string{"open", "owner", addNode, "owner", "owner"}) {
			t.Fatalf("replacement owner accepted %v", b.calls)
		}
	})

	t.Run("lost after reload", func(t *testing.T) {
		for _, failure := range []string{"disconnect", "replacement"} {
			b := &unitRefBusStub{manager: ":1.1"}
			r, err := holdUpgradeUnits(ctx, b.open)
			if err != nil {
				t.Fatal(err)
			}
			if failure == "disconnect" {
				b.fail = "owner"
			} else {
				b.manager = ":1.9"
			}
			if r.check(ctx) == nil {
				t.Fatalf("continued after %s", failure)
			}
			n := len(b.calls)
			b.manager, b.fail = ":1.1", ""
			if r.check(ctx) == nil || len(b.calls) != n || r.release() == nil || b.closes != 1 {
				t.Fatalf("recovered or leaked after %s", failure)
			}
		}
	})

	t.Run("release errors stop the attempt and close the sender", func(t *testing.T) {
		for _, op := range []string{"owner", dropHelper, dropNode, "close"} {
			b := &unitRefBusStub{manager: ":1.1"}
			r, err := holdUpgradeUnits(ctx, b.open)
			if err != nil {
				t.Fatal(err)
			}
			b.fail = op
			if r.release() == nil || b.closes != 1 || r.check(ctx) == nil {
				t.Fatalf("lost release error %s", op)
			}
		}
	})
}
