package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func upgradeRecoverFixture() ([]string, serviceinstall.RebootRecovery) {
	r := serviceinstall.RebootRecovery{
		PlanPath: "/protected/plan.json", RecoveryDir: "/owner", ReleasesDir: "/releases", Schema: "public",
		CheckpointSHA256: strings.Repeat("a", 64), OperatorIntentSHA256: strings.Repeat("b", 64),
		DecisionSHA256: strings.Repeat("c", 64), PublisherSHA256: strings.Repeat("d", 64),
		SourceManifestSHA256: strings.Repeat("e", 64), ControlPlaneSHA256: strings.Repeat("f", 64),
	}
	return []string{"--recover", "--plan", r.PlanPath, "--recovery-dir", r.RecoveryDir,
		"--releases", r.ReleasesDir, "--schema", r.Schema, "--checkpoint-sha256", r.CheckpointSHA256,
		"--operator-intent-sha256", r.OperatorIntentSHA256, "--decision-sha256", r.DecisionSHA256,
		"--publisher-sha256", r.PublisherSHA256, "--source-manifest-sha256", r.SourceManifestSHA256,
		"--control-plane-sha256", r.ControlPlaneSHA256, "--observer-fd", "3"}, r
}

// Every valid case injects execution. No test wraps or consumes descriptor 3.
func TestUpgradeRecover(t *testing.T) {
	args, expected := upgradeRecoverFixture()
	if !expected.Valid() {
		t.Fatal("invalid recovery fixture")
	}
	for _, name := range []string{"accepted", "parent_deadline", "refused", "canceled_before", "canceled_during", "expired", "empty_receipt", "short_write", "write_error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var end time.Time
			switch name {
			case "parent_deadline", "expired":
				end = time.Now().Add(time.Minute)
				if name == "expired" {
					end = time.Now().Add(-time.Second)
				}
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, end)
				defer stop()
			case "canceled_before":
				cancel()
			}
			var out bytes.Buffer
			var w io.Writer = &out
			badWriter := &recoveryRefusedOutput{}
			if name == "short_write" || name == "write_error" {
				w = badWriter
				if name == "write_error" {
					badWriter.err = io.ErrClosedPipe
				}
			}
			raw := []byte(`{"outcome":"rolled_back","ready":"not_claimed"}`)
			original := slices.Clone(raw)
			calls := 0
			err := runUpgradeRecover(ctx, args, w, func(step context.Context, got serviceinstall.RebootRecovery) ([]byte, error) {
				calls++
				deadline, bounded := step.Deadline()
				if got != expected || !bounded || step.Err() != nil || time.Until(deadline) > 5*time.Minute ||
					name == "parent_deadline" && !deadline.Equal(end) {
					t.Fatal("changed request or deadline")
				}
				if name == "refused" {
					return raw, serviceinstall.ErrRecoveryRequired
				}
				if name == "canceled_during" {
					cancel()
				}
				if name == "empty_receipt" {
					return nil, nil
				}
				return raw, nil
			})
			if !bytes.Equal(raw, original) {
				t.Fatal("modified service receipt")
			}
			if name == "accepted" || name == "parent_deadline" {
				if err != nil || calls != 1 || out.String() != string(raw)+"\n" {
					t.Fatal("incorrect recovery output", err)
				}
				return
			}
			wantCalls := 1
			if name == "canceled_before" || name == "expired" {
				wantCalls = 0
			}
			if err == nil || calls != wantCalls || out.Len() != 0 {
				t.Fatalf("failed recovery returned err=%v calls=%d output=%q", err, calls, out.String())
			}
			if (name == "canceled_before" || name == "canceled_during") && !errors.Is(err, context.Canceled) ||
				name == "expired" && !errors.Is(err, context.DeadlineExceeded) ||
				name == "refused" && !errors.Is(err, serviceinstall.ErrRecoveryRequired) {
				t.Fatal("lost refusal", err)
			}
			if name == "short_write" || name == "write_error" {
				if badWriter.calls != 1 || badWriter.got != string(raw)+"\n" {
					t.Fatal("partial output retried or changed")
				}
			}
		})
	}
}

func TestUpgradeRecoverArguments(t *testing.T) {
	args, _ := upgradeRecoverFixture()
	refused := func(t *testing.T, values []string) {
		t.Helper()
		var out bytes.Buffer
		err := runUpgradeRecover(context.Background(), values, &out, func(context.Context, serviceinstall.RebootRecovery) ([]byte, error) {
			t.Fatal("malformed request reached execution")
			return nil, nil
		})
		if !errors.Is(err, errUpgradeRecoverUsage) || out.Len() != 0 {
			t.Fatal("malformed request accepted", err)
		}
	}
	for i := 1; i < len(args); i += 2 {
		for _, mutation := range []string{"missing", "duplicate", "empty", "flag_value", "short_alias", "equals_alias", "newline", "nul"} {
			t.Run(args[i]+"/"+mutation, func(t *testing.T) {
				v := slices.Clone(args)
				switch mutation {
				case "missing":
					v = append(v[:i], v[i+2:]...)
				case "duplicate":
					v = append(v, v[i], v[i+1])
				case "empty":
					v[i+1] = ""
				case "flag_value":
					v[i+1] = "--recover"
				case "short_alias":
					v[i] = strings.TrimPrefix(v[i], "-")
				case "equals_alias":
					v = append(append(v[:i:i], v[i]+"="+v[i+1]), v[i+2:]...)
				case "newline":
					v[i+1] += "\n"
				case "nul":
					v[i+1] += "\x00"
				}
				refused(t, v)
			})
		}
	}
	for _, mode := range []string{"", "-recover", "--recover=true", "--recover=false", "--apply", "--help"} {
		t.Run("mode/"+mode, func(t *testing.T) {
			v := slices.Clone(args)
			v[0] = mode
			refused(t, v)
		})
	}
	for _, extra := range []string{"--recover", "--unknown", "--", "positional"} {
		t.Run("extra/"+extra, func(t *testing.T) { refused(t, append(slices.Clone(args), extra)) })
	}
	for _, fd := range []string{"0", "4", "03", "+3", "3 ", "-3"} {
		t.Run("fd/"+fd, func(t *testing.T) {
			v := slices.Clone(args)
			v[len(v)-1] = fd
			refused(t, v)
		})
	}
	for i := 9; i < len(args)-2; i += 2 {
		for _, value := range []string{strings.Repeat("a", 63), strings.Repeat("0", 64), strings.Repeat("A", 64)} {
			t.Run(args[i]+"/"+value, func(t *testing.T) {
				v := slices.Clone(args)
				v[i+1] = value
				refused(t, v)
			})
		}
	}
	refused(t, args[1:])
	refused(t, args[:len(args)-1])
	for _, values := range [][]string{{"node", "upgrade-apply"}, {"node", "upgrade-apply", "--recover"}} {
		var out bytes.Buffer
		if err := run(values, &out); !errors.Is(err, errUpgradeRecoverUsage) || out.Len() != 0 {
			t.Fatal("unguarded recovery dispatch", err)
		}
	}
}

func TestUpgradeRecoverMissingDependencies(t *testing.T) {
	args, _ := upgradeRecoverFixture()
	var out bytes.Buffer
	unexpected := func(context.Context, serviceinstall.RebootRecovery) ([]byte, error) {
		t.Fatal("invalid caller reached execution")
		return nil, nil
	}
	for _, err := range []error{
		runUpgradeRecover(nil, args, &out, unexpected),
		runUpgradeRecover(context.Background(), args, nil, unexpected),
		runUpgradeRecover(context.Background(), args, &out, nil),
	} {
		if !errors.Is(err, errUpgradeRecoverUsage) || out.Len() != 0 {
			t.Fatal("invalid caller accepted", err)
		}
	}
}

type recoveryRefusedOutput struct {
	err    error
	calls  int
	got    string
	cancel context.CancelFunc
}

func (w *recoveryRefusedOutput) Write(p []byte) (int, error) {
	w.calls++
	w.got = string(p)
	if w.cancel != nil {
		w.cancel()
		return len(p), nil
	}
	return len(p) - 1, w.err
}

func TestUpgradeRecoverCanceledOutput(t *testing.T) {
	args, _ := upgradeRecoverFixture()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &recoveryRefusedOutput{cancel: cancel}
	err := runUpgradeRecover(ctx, args, w, func(context.Context, serviceinstall.RebootRecovery) ([]byte, error) {
		return []byte("receipt"), nil
	})
	if !errors.Is(err, context.Canceled) || w.calls != 1 || w.got != "receipt\n" {
		t.Fatal("canceled output succeeded or retried", err, w.calls)
	}
}
