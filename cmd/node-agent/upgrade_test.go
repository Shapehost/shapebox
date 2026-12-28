package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestControlledHeartbeat(t *testing.T) {
	for _, name := range []string{"accepted", "deferred", "revoked", "uncertain", "canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var out bytes.Buffer
			calls := 0
			uncertain := errors.New("uncertain")
			first, err := controlledHeartbeat(ctx, &out, func(step context.Context) error {
				calls++
				if deadline, ok := step.Deadline(); !ok || time.Until(deadline) > 180*time.Second || out.Len() == 0 {
					t.Fatal("missing deadline or startup evidence")
				}
				switch name {
				case "deferred":
					return &nodeclient.QualificationDeferred{}
				case "revoked":
					return nodeclient.ErrNodeRevoked
				case "uncertain":
					return uncertain
				case "canceled":
					cancel()
				}
				return nil
			})
			if calls != 1 {
				t.Fatal("startup retried")
			}
			switch name {
			case "accepted", "deferred":
				if err != nil || first.started.IsZero() || nodeclient.HeartbeatAccepted(first.result) != (name == "deferred") {
					t.Fatal("lost original result")
				}
			default:
				want := map[string]error{"revoked": nodeclient.ErrNodeRevoked, "uncertain": uncertain, "canceled": context.Canceled}
				if !errors.Is(err, want[name]) || !first.started.IsZero() {
					t.Fatal("continued after failed startup")
				}
			}
		})
	}
}
