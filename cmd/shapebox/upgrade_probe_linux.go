package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

var (
	errUpgradeProbePID      = errors.New("invalid upgrade helper PID")
	errUpgradeProbeIdentity = errors.New("upgrade probe requires the node account alone")
)

// The parent supplies only the already observed helper PID. The child
// cannot select a socket or request any operation beyond observation.
func upgradeProbeChild(args []string, out io.Writer) error {
	if len(args) != 1 {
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
	reply, err := localhelper.ProbeProcess(ctx, "/run/shapebox-helper/helper.sock", int(pid))
	if err != nil {
		return err
	}
	// Keep the canonical protocol shape while discarding unrelated host
	// details, findings and artifact paths before crossing the pipe.
	s := reply.Snapshot
	reply.Snapshot = installer.Snapshot{ObservedAt: s.ObservedAt, BootID: s.BootID, DataDir: s.DataDir, Status: s.Status}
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
