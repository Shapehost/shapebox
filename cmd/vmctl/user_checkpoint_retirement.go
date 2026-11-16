package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ccycv/agents-cloud/internal/userclient"
	"golang.org/x/sys/unix"
)

func readResumeRetirementInput(path string) ([]byte, error) {
	fail := errors.New("retirement input must be an owned regular single-link JSON file, not writable by other users, at most 65536 bytes")
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fail
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, fail
	}
	f := os.NewFile(uintptr(fd), "retirement-input")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || before.Mode&0022 != 0 || before.Size < 1 || before.Size > 65536 {
		return nil, fail
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 || int64(len(raw)) != before.Size || unix.Fstat(fd, &after) != nil {
		return nil, fail
	}
	before.Atim = after.Atim // Reading may update access time; identity/content metadata must stay fixed.
	if before != after {
		return nil, fail
	}
	return raw, nil
}
func userCheckpointRetirementCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user checkpoint-resume-retire", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated profile")
	ca := f.String("ca-file", "", "custom TLS CA")
	dev := f.Bool("dev-loopback", false, "explicit loopback development HTTP")
	name := f.String("request", "", "stable request name for exact replay")
	project := f.String("project", "", "project ID")
	machine := f.String("machine", "", "machine ID")
	path := f.String("input-file", "", "absolute non-secret JSON constraints file")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *name == "" || *project == "" || *machine == "" || *path == "" {
		return errors.New("checkpoint-resume-retire requires --request, --project, --machine and --input-file")
	}
	raw, e := readResumeRetirementInput(*path)
	if e != nil {
		return e
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, e := c.RetireCheckpointResume(ctx, *name, *project, *machine, raw)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
