//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"reflect"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Restricted L10 comparison inputs only. The operator keeps its own
// confirmation. The installed journal remains the source of the receipt.
// No live decision can be reconstructed or authorized from these files.
type ins01ComparisonStart struct {
	Version          int
	Node             string
	SourceInvocation string
	Source           hostruntime.GenerationObservation
	Head             machines.UpgradeIssuerHead
	Registration     upgradegrant.RollbackHeartbeatRegistration
}
type ins01ComparisonEnd struct {
	Version             int
	BeforeSHA256        string
	ReceiptSHA256       string
	RestoredInvocation  string
	Restored            hostruntime.GenerationObservation
	PendingMarkerAbsent bool
}

// The observer is the only writer until it joins. Settlement then owns
// the two observations. Never probe again to fill in a missing sample.
type ins01Comparison struct {
	dir              *os.File
	source, restored hostruntime.GenerationObservation
	start            ins01ComparisonStart
	saved            retirementStamp
	raw              []byte
}

func (c *ins01Comparison) readSource(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	g, err := ins01ObservedGeneration(ctx, pid)
	if c != nil && err == nil {
		c.source = g
	}
	return g, err
}

func (c *ins01Comparison) readRestored(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	g, err := ins01ObservedGeneration(ctx, pid)
	if c != nil && err == nil {
		c.restored = g
	}
	return g, err
}

// Save the independently observed registration before publishing the
// in-memory signal that permits the stopped-node readiness exchange.
func (c *ins01Comparison) before(ctx context.Context, node string, unit upgradeUnitObservation,
	head machines.UpgradeIssuerHead, reg upgradegrant.RollbackHeartbeatRegistration) error {
	if c == nil || c.raw != nil || !unit.validInvocation() || !reg.Valid() || reg.Node != node ||
		head.HeadSHA256 != reg.IssuerHeadSHA256 || !c.source.Valid() || !c.source.RestrictedNetwork ||
		!c.source.Generation.ValidQualificationGeneration() || c.source.SHA256 != reg.SourceGeneration ||
		upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	if _, ok := ins01InventoryDir(c.dir); !ok {
		return ErrRecoveryRequired
	}
	c.start = ins01ComparisonStart{1, node, unit.invocation, c.source, head, reg}
	var err error
	c.raw, err = json.Marshal(c.start)
	if err != nil {
		return ErrRecoveryRequired
	}
	c.saved, err = c.put(ctx, "before.json", c.raw)
	if err != nil || !c.original(ctx, "before.json") {
		return ErrRecoveryRequired
	}
	return nil
}

// Called only after independently checking the promoted history, audit,
// journal and marker absence. A successful write is not a launch result.
func (c *ins01Comparison) after(ctx context.Context, reg upgradegrant.RollbackHeartbeatRegistration, old, current upgradeUnitObservation, receipt string, fresh func(context.Context) bool) error {
	if c == nil || !c.original(ctx, "before.json") || reg != c.start.Registration || !reg.Valid() ||
		!old.validInvocation() || old.invocation != c.start.SourceInvocation || !current.validInvocation() ||
		old.invocation == current.invocation || !validHash(receipt) || receipt == reg.Binding.FromReceiptSHA256 ||
		!c.restored.Valid() || !c.restored.RestrictedNetwork || c.restored.SHA256 != reg.Generation ||
		!c.restored.Generation.ValidQualificationGeneration() {
		return ErrRecoveryRequired
	}
	want := c.start.Source.Generation
	if want.CgroupInode == c.restored.Generation.CgroupInode {
		return ErrRecoveryRequired
	}
	want.CgroupInode = c.restored.Generation.CgroupInode
	if !reflect.DeepEqual(want, c.restored.Generation) || fresh == nil || !fresh(ctx) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	raw, err := json.Marshal(ins01ComparisonEnd{1, hash(c.raw), receipt, current.invocation, c.restored, true})
	if err != nil {
		return ErrRecoveryRequired
	}
	if _, err = c.put(ctx, "after.json", raw); err != nil || !c.original(ctx, "before.json", "after.json") || !fresh(ctx) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

const ins01ComparisonLimit = 64 << 10

func (c *ins01Comparison) original(ctx context.Context, entries ...string) bool {
	if c == nil || len(c.raw) == 0 || upgradeReviewExpired(ctx) {
		return false
	}
	parent, ok := ins01InventoryDir(c.dir, entries...)
	encoded, err := json.Marshal(c.start)
	return ok && err == nil && bytes.Equal(c.raw, encoded) && parent.dev == c.saved.dev &&
		c.matches(ctx, "before.json", c.saved, c.raw)
}

func (c *ins01Comparison) matches(ctx context.Context, name string, stamp retirementStamp, raw []byte) bool {
	parent, ok := ownerDirectoryStamp(c.dir)
	if !ok || parent.Dev != stamp.dev || upgradeReviewExpired(ctx) {
		return false
	}
	got, err := readPrivateEntry(c.dir, stamp.dev, name, false, ins01ComparisonLimit, func(f *os.File, size int64) error {
		if int64(len(raw)) != size {
			return ErrRecoveryRequired
		}
		b, e := io.ReadAll(io.LimitReader(f, size+1))
		if e != nil || !bytes.Equal(b, raw) {
			return ErrRecoveryRequired
		}
		return nil
	})
	end, ok := ownerDirectoryStamp(c.dir)
	return err == nil && got == stamp && ok && end == parent && !upgradeReviewExpired(ctx)
}

func (c *ins01Comparison) put(ctx context.Context, name string, raw []byte) (retirementStamp, error) {
	if c == nil || (name != "before.json" && name != "after.json") || len(raw) == 0 || len(raw) > ins01ComparisonLimit {
		return retirementStamp{}, ErrRecoveryRequired
	}
	if _, ok := ownerDirectoryStamp(c.dir); !ok {
		return retirementStamp{}, ErrRecoveryRequired
	}
	stamp, err := publishPrivateObservation(ctx, c.dir, name, ins01ComparisonLimit, (*os.File).Sync, func(f *os.File) error {
		n, err := f.Write(raw)
		if err != nil || n != len(raw) {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err != nil || !c.matches(ctx, name, stamp, raw) {
		return retirementStamp{}, ErrRecoveryRequired
	}
	return stamp, nil
}
