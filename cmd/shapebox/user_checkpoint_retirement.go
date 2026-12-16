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

	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

func readResumeRetirementInput(path string) ([]byte, error) {
	return readOwnedFile(path, 65536, errors.New("retirement input must be an owned regular single-link JSON file, not writable by other users, at most 65536 bytes"))
}

// readOwnedFile reads one absolute, caller-owned, single-link regular file
// that no other user can write, of 1..limit bytes. The final component cannot
// be a symlink. The caller must trust the directory path.
func readOwnedFile(path string, limit int64, fail error) ([]byte, error) {
	return readOwnedFileBounds(path, 1, limit, 0022, fail)
}

func readOwnedFileBounds(path string, minimum, limit int64, forbidden os.FileMode, fail error) ([]byte, error) {
	var raw []byte
	err := withOwnedFileBounds(path, minimum, limit, forbidden, fail, func(r io.Reader) error {
		var err error
		raw, err = io.ReadAll(r)
		return err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// withOwnedFileBounds checks the same descriptor before and after consumption.
// The caller must wait for success before using any results from consume.
func withOwnedFileBounds(path string, minimum, limit int64, forbidden os.FileMode, fail error, consume func(io.Reader) error) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fail
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return fail
	}
	f := os.NewFile(uintptr(fd), "retirement-input")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || os.FileMode(before.Mode)&forbidden != 0 || before.Size < minimum || before.Size > limit {
		return fail
	}
	// Reserve one extra byte to detect growth. Exactly that byte must remain.
	r := &io.LimitedReader{R: f, N: before.Size + 1}
	if consume(r) != nil || r.N != 1 || unix.Fstat(fd, &after) != nil {
		return fail
	}
	before.Atim = after.Atim // Reading may update access time; identity/content metadata must stay fixed.
	if before != after {
		return fail
	}
	return nil
}

func userCheckpointRetirementCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("user checkpoint-resume-retire", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".shapebox"), "private authenticated profile")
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
