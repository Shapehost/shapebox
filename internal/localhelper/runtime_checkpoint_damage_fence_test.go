package localhelper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/transitiontest"
)

func helperDamageFenceCommand() hostruntime.CheckpointDamageFenceCommand {
	q, _ := helperPrelaunchFixture()
	c, _ := transitiontest.DamageFence(q.Resume, strings.Repeat("6", 32), strings.Repeat("f1", 16))
	return c
}

type checkpointDamageFencerFake struct {
	runtimeFake
	calls   int
	lookups int
	result  *hostruntime.CheckpointDamageFenceResult
	replay  bool
	err     error
}

func (f *checkpointDamageFencerFake) FenceCheckpointDamageReceipt(_ context.Context, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult], error) {
	f.calls++
	var z hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]
	if f.err != nil {
		return z, f.err
	}
	r := hostruntime.CheckpointDamageFenceResult{Version: 1, Command: c, CommandSHA256: c.SHA256(), Diagnosis: c.Observation.Diagnosis, CompletedAt: time.Now().UTC()}
	r.Diagnosis.ObservedAt = c.IssuedAt
	if f.result != nil {
		r = *f.result
	}
	if f.replay {
		raw, _ := json.Marshal(r)
		h := sha256.Sum256(raw)
		return hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]{Result: r, ExistingResultSHA256: hex.EncodeToString(h[:])}, nil
	}
	return hostruntime.ExecutedReceipt[hostruntime.CheckpointDamageFenceResult]{Result: r}, nil
}

func (f *checkpointDamageFencerFake) LookupCheckpointDamageFence(_ context.Context, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error) {
	f.lookups++
	if f.result == nil {
		return hostruntime.CheckpointDamageFenceResult{}, false, f.err
	}
	return *f.result, true, f.err
}
