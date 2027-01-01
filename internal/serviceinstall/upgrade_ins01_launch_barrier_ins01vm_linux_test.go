//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestINS01NodeBarrierRejectsDrift(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	root := t.TempDir()
	data, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	h := &ins01StageHolders{reviewed: strings.Repeat("a", 64), state: restoredObserverState{data: data}, live: func(context.Context) error { return nil }}
	path := filepath.Join(root, "service-upgrade", "0001-"+h.reviewed, nodeVerifiedName)
	if ok, err := h.verifiedNode(ctx); ok || err != nil {
		t.Fatal("absent record")
	}
	if os.MkdirAll(filepath.Dir(path), 0700) != nil || os.WriteFile(path, []byte("test"), 0600) != nil {
		t.Fatal("fixture")
	}
	if os.Geteuid() == 0 && os.Getegid() == 0 {
		if ok, err := h.verifiedNode(ctx); !ok || err != nil {
			t.Fatal("record missing")
		}
	}
	if os.Link(path, path+".old") != nil {
		t.Fatal("fixture")
	}
	if ok, err := h.verifiedNode(ctx); ok || err == nil {
		t.Fatal("hard link")
	}
	if os.Remove(path) != nil || os.Symlink(path+".old", path) != nil {
		t.Fatal("fixture")
	}
	if ok, err := h.verifiedNode(ctx); ok || err == nil {
		t.Fatal("symbolic link")
	}
	o := &stageObserver{}
	o.retired.Store(true)
	h.stage.Store(o)
	b := &ins01InstallerBarrier{guard: h, exchange: &ins01Exchange{}}
	if b.exclusive(ctx) == nil || b.passed.Load() || !b.lost.Load() {
		t.Fatal("stale barrier")
	}
}

func TestINS01NodeBarrierRequiresStage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	hash := strings.Repeat("a", 64)
	s := &ins01LaunchSession{timeline: &ins01LaunchTimeline{draft: &ins01LaunchDraft{reviewed: hash}}, barrier: &ins01SupervisorBarrier{arrived: make(chan struct{}), measured: make(chan struct{})}}
	q := ins01LaunchChallenge{Role: ins01ConfirmMeasurement, Reviewed: hash}
	if _, err := s.answer(ctx, q); err == nil || !s.failed.Load() {
		t.Fatal("missing data holder")
	}
	select {
	case <-s.barrier.arrived:
		t.Fatal("premature observation")
	default:
	}
}
