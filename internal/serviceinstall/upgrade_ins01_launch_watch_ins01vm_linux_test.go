//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"testing"
)

func TestINS01HolderSlot(t *testing.T) {
	digest := hash([]byte("slot"))
	scope := upgradeLaunchScope{installation: digest, generation: digest, reviewed: digest, observation: digest, boot: "8aac1f81-3622-4c65-8106-d634cecee499"}
	scope.data.BootID = scope.boot
	stamp := func(ino uint64) upgradeJournalStamp { return upgradeJournalStamp{Dev: 100, Ino: ino} }
	p := ins01SlotPins{stamp(4), stamp(5), stamp(6), stamp(6)}
	p.Occupied.Size = int64(len(scope.ownerRecord(digest, p.Directory, p.Lock, p.Empty)))
	a, ok := p.expected(scope, digest)
	if !ok || !validHash(a.commitment()) {
		t.Fatal("valid owner slot")
	}

	for _, change := range []func(*ins01SlotPins){
		func(p *ins01SlotPins) { p.Empty.Size = 1 }, func(p *ins01SlotPins) { p.Lock.Size = 1 },
		func(p *ins01SlotPins) { p.Directory.Ino = p.Empty.Ino }, func(p *ins01SlotPins) { p.Occupied.Dev++ },
		func(p *ins01SlotPins) { p.Occupied.Ino++ }, func(p *ins01SlotPins) { p.Occupied.Size-- },
		func(p *ins01SlotPins) { p.Lock.Dev++ }, func(p *ins01SlotPins) { p.Lock.Ino = p.Empty.Ino },
	} {
		mutated := p
		change(&mutated)
		if _, ok := mutated.expected(scope, digest); ok {
			t.Fatal("unbound slot")
		}
	}
	var watch ins01SlotWatch
	if watch.check(context.Background()) == nil || !watch.lost.Load() {
		t.Fatal("zero watch")
	}
}
