package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"os"
	"path/filepath"
	"time"
)

func userIdleCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control-plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private user client state")
	ca := f.String("ca-file", "", "CA PEM")
	dev := f.Bool("dev-loopback", false, "literal loopback HTTP only")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	lease := f.String("lease", "", "lease ID")
	key := f.String("request", "", "stable keepalive request key; reuse after ambiguous reply")
	idle := f.Int("idle-seconds", 0, "idle threshold60..86400;0disabled")
	maximum := f.Int("max-runtime-seconds", 0, "running interval limit60..604800;0disabled")
	reporter := f.String("reporter", "", "stable application reporter identity, 1..64 bytes")
	generation := f.Int64("generation", 0, "current machine generation")
	sequence := f.Int64("sequence", 0, "positive monotonic application sequence; reuse after ambiguous reply")
	ttl := f.Int("ttl-seconds", 0, "lease duration30..300")
	timeout := f.Duration("timeout", 30*time.Second, "request timeout1s..2m")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *timeout < time.Second || *timeout > 2*time.Minute {
		return errors.New("invalid idle command flags")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if args[0] == "activity" {
		if e = c.ReportActivity(ctx, *project, *machine, *reporter, *generation, *sequence); e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]bool{"accepted": true})
	}
	raw, e := c.IdleAction(ctx, *project, *machine, args[0], *lease, *key, *ttl, userclient.IdlePolicy{Version: 1, IdleSeconds: *idle, MaxRuntimeSeconds: *maximum})
	if e != nil {
		return e
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return errors.New("invalid idle response")
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
