package serviceinstall

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Independently captured before the source stops. Keep only value fields,
// never an alias into the writer's mutable proposal or process records.
type restoredFleetSource struct {
	installation, reviewed, generation, boot, units string
	capacity                                        hostruntime.FleetLimits
	process                                         upgradeHelperProcess
	invocation                                      string
	captured                                        uint64
}

// Bind the entire running service set, including the optional forwarding
// unit. Direct JSON encoding of runningUpgradeUnits drops private fields.
func (u runningUpgradeUnits) stageUnitsDigest() string {
	unit := func(v upgradeUnitObservation) []any {
		return []any{v.ServiceState, v.control, v.changed, v.invocation, v.started}
	}
	process := func(p upgradeHelperProcess) []any {
		return []any{p.pid, p.start, p.digest, p.executable}
	}
	raw, err := json.Marshal([]any{"shapebox/stage-units/v1", u.bootID,
		unit(u.node), unit(u.helper), unit(u.forwarding), process(u.nodeProcess), process(u.process),
		u.cgroupDevice, u.cgroupInode, u.nodeInode, u.supervisorInode})
	if err != nil {
		return ""
	}
	return hash(raw)
}

// Both processes capture the same source independently. Their local
// observation times must be valid but need not be equal.
func (s restoredFleetSource) stageDigest() string {
	p := s.process
	if !validHash(s.units) || s.captured == 0 || !p.pinned() || !validHash(p.digest) || !validHash(s.installation) || !validHash(s.reviewed) || !validHash(s.generation) || !fsidentity.ValidUUID(s.boot) || !upgradeID.MatchString(s.invocation) || s.invocation == "00000000000000000000000000000000" {
		return ""
	}
	body, err := json.Marshal([]any{"shapebox/stage-source/v2", s.units, s.installation, s.reviewed, s.generation, s.boot, s.capacity, p.pid, p.start, p.digest, p.executable, s.invocation})
	if err != nil {
		return ""
	}
	return hash(body)
}

// Bind the entire canonical proposal observation, including the host
// sample needed later to reconstruct the same historical receipt.
func (s restoredFleetSource) observationDigest(observation string) string {
	if observation == "" || len(observation) > 128<<10 {
		return ""
	}
	source := s.stageDigest()
	if source == "" {
		return ""
	}
	return hash([]byte("shapebox/stage-observation/v1\x00" + source + hash([]byte(observation))))
}

func (s restoredFleetSource) boundDigest(observation, trust string) string {
	digest := s.observationDigest(observation)
	if digest == "" || !validHash(trust) {
		return ""
	}
	return hash([]byte(digest + trust))
}

func (s restoredFleetSource) matches(proof upgradeHistoricalProof, reviewed string, helper stoppedUpgradeUnits) bool {
	cfg := proof.Installed.Config.Runtime
	return validHash(s.installation) && proof.Installed.Digest == s.installation &&
		cfg != nil && cfg.Capacity == s.capacity && validHash(reviewed) && reviewed == s.reviewed &&
		proof.Generation.SHA256() == s.generation && s.boot == proof.Generation.BootID && helper.bootID == s.boot &&
		s.process.pinned() && helper.process.pinned() && s.process.executable == helper.process.executable &&
		s.process.digest == proof.Installed.Agent.SHA256 && s.process.digest == helper.process.digest &&
		s.process.start < helper.process.start && helper.helper.MainPID == helper.process.pid &&
		helper.helper.validInvocation() && upgradeID.MatchString(s.invocation) && s.invocation != strings.Repeat("0", 32) &&
		s.invocation != helper.helper.invocation && s.captured > 0 && s.captured < helper.helper.started
}

// Compare both services across a live generation probe. The observer
// independently verifies the holder before and after the probe.
func captureRestoredFleetSource(ctx context.Context, installed Plan, reviewed, generation string, live runningReportReview, owns func(context.Context, upgradeHelperProcess) bool, clock func() (uint64, error)) (restoredFleetSource, error) {
	var zero restoredFleetSource
	if upgradeReviewExpired(ctx) || installed.Config.Runtime == nil || !validHash(reviewed) || !validHash(generation) ||
		live.observe == nil || live.generation == nil || owns == nil || clock == nil {
		return zero, ErrRecoveryRequired
	}
	capacity := installed.Config.Runtime.Capacity
	digest := installed.Agent.SHA256
	before, err := live.observe(ctx, installed, digest)
	if err != nil || !before.node.validInvocation() || !before.nodeProcess.pinned() ||
		before.nodeProcess.pid != before.node.MainPID || before.nodeProcess.digest != digest ||
		before.nodeInode == 0 || before.supervisorInode == 0 ||
		!before.helper.validInvocation() || before.process.pid != before.helper.MainPID ||
		!before.process.pinned() || before.process.digest != digest || !owns(ctx, before.process) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	g, err := live.generation(ctx, before.process.pid)
	if err != nil || !g.Valid() || !g.Generation.ValidQualificationGeneration() || g.SHA256 != generation ||
		g.Generation.BootID != before.bootID || g.Generation.HelperSHA256 != digest ||
		g.Generation.CgroupDevice != before.cgroupDevice || g.Generation.CgroupInode != before.cgroupInode || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	current, err := live.observe(ctx, installed, digest)
	if err != nil || current != before || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	captured, err := clock()
	if err != nil || captured < before.node.changed || captured < before.forwarding.changed || captured < before.helper.changed || !owns(ctx, current.process) || upgradeReviewExpired(ctx) {
		return zero, ErrRecoveryRequired
	}
	return restoredFleetSource{installation: installed.Digest, reviewed: reviewed, generation: generation, boot: before.bootID,
		units: before.stageUnitsDigest(), capacity: capacity, process: before.process, invocation: before.helper.invocation, captured: captured}, nil
}
