package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

var (
	errUpgradeProbePID      = errors.New("invalid upgrade helper PID")
	errUpgradeProbeIdentity = errors.New("upgrade probe requires the node account alone")
)

// The parent supplies the observed PID and, for limits, a nonce. The child
// cannot select a socket or request any operation beyond observation.
func runUpgradeProbeChild(args []string, out io.Writer, command serviceinstall.UpgradeProbeCommand) error {
	if command == serviceinstall.UpgradeProbeCandidateLimits {
		if len(args) != 2 || !hostruntime.ValidLimitsChallenge(args[1]) {
			return errUpgradeProbePID
		}
	} else if len(args) != 1 {
		return errUpgradeProbePID
	}
	pid, err := strconv.ParseInt(args[0], 10, 32)
	if err != nil || pid <= 1 || strconv.FormatInt(pid, 10) != args[0] {
		return errUpgradeProbePID
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 ||
		os.Getuid() != int(serviceinstall.UID) || os.Geteuid() != int(serviceinstall.UID) ||
		os.Getgid() != int(serviceinstall.GID) || os.Getegid() != int(serviceinstall.GID) {
		return errUpgradeProbeIdentity
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const socket = "/run/shapebox-helper/helper.sock"
	switch command {
	case serviceinstall.UpgradeProbeCandidateLimits:
		c, err := localhelper.CandidateLimitsProcess(ctx, socket, int(pid), args[1])
		if err != nil {
			return errors.New("upgrade candidate limits unavailable")
		}
		return writeUpgradeObservation(ctx, out, c)
	case serviceinstall.UpgradeProbeStoppedStack:
		stack, err := localhelper.StoppedStackProcess(ctx, socket, int(pid))
		if err != nil || !stack.Valid() {
			return errors.New("upgrade helper stopped stack unavailable")
		}
		return writeUpgradeObservation(ctx, out, stack)
	case serviceinstall.UpgradeProbeGeneration:
		g, err := localhelper.GenerationProcess(ctx, socket, int(pid))
		if err != nil || !g.Valid() || !g.Generation.ValidQualificationGeneration() {
			return errors.New("upgrade helper generation unavailable")
		}
		return writeUpgradeObservation(ctx, out, g)
	case serviceinstall.UpgradeProbeSnapshot:
		// Redact the snapshot below.
	default:
		return errors.New("unknown upgrade probe")
	}
	reply, err := localhelper.ProbeProcess(ctx, socket, int(pid))
	if err != nil {
		return err
	}
	// Keep the canonical protocol shape while discarding unrelated host
	// details, findings and artifact paths before crossing the pipe.
	s := reply.Snapshot
	reply.Snapshot = installer.Snapshot{ObservedAt: s.ObservedAt, BootID: s.BootID, DataDir: s.DataDir, Status: s.Status}
	return writeUpgradeObservation(ctx, out, reply)
}

func writeUpgradeObservation(ctx context.Context, out io.Writer, reply any) error {
	raw, err := json.Marshal(reply)
	if err != nil || len(raw) > 16384 || ctx.Err() != nil {
		return errors.New("upgrade helper observation unavailable")
	}
	n, err := out.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}
