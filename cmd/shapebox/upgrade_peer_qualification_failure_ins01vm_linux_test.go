//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

import (
	"context"
	"testing"
	"time"
)

// Keep only the first failed condition. The observer never forwards
// database errors, credentials, receipt bytes or caller-provided strings.
func (w *ins01QualificationWitness) reject(stage string) error {
	w.failure.CompareAndSwap(nil, &stage)
	return errINS01Peer
}

func (w *ins01QualificationWitness) readFailed(ctx, step context.Context, stage string) error {
	if ctx.Err() != nil {
		return w.reject("stopped")
	}
	if step.Err() != nil {
		return w.reject("timeout")
	}
	return w.reject(stage)
}

func (w *ins01QualificationWitness) reason(why string) string {
	stage := w.failure.Load()
	if why != "launch-qualification-witness" || stage == nil {
		return why
	}
	switch *stage {
	case "baseline", "handoff", "sample", "stopped", "clock", "epoch", "changed", "challenge", "receipt", "final",
		"guard", "login", "begin", "missing", "query", "count", "commit", "recheck", "timeout":
		return "launch-qualification-" + *stage
	}
	return why
}

func TestINS01PeerQualificationCause(t *testing.T) {
	const generic = "launch-qualification-witness"
	for _, reason := range []string{"guard", "missing", "timeout", "stopped", "unexpected detail"} {
		t.Run(reason, func(t *testing.T) {
			w := new(ins01QualificationWitness)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			step, stop := context.WithTimeout(ctx, time.Hour)
			defer stop()
			label := reason
			switch reason {
			case "timeout":
				stop()
				label = "query"
			case "stopped":
				cancel()
				label = "commit"
			}
			if w.reason(generic) != generic || w.readFailed(ctx, step, label) != errINS01Peer || w.reject("sample") != errINS01Peer {
				t.Fatal("failure lost")
			}
			want := "launch-qualification-" + reason
			if reason == "unexpected detail" {
				want = generic
			}
			if w.reason(generic) != want || w.reason("") != "" || w.reason("launch-child-stage") != "launch-child-stage" {
				t.Fatal("failure changed or leaked")
			}
		})
	}
}
