package androidorientation

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

type Runner func(context.Context, string, ...string) ([]byte, error)

var containerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ErrWindow = errors.New("Android window orientation unconfirmed")

func rotation(orientation string) (string, error) {
	switch orientation {
	case "portrait":
		return "0", nil
	case "landscape":
		return "1", nil
	}
	return "", ErrWindow
}

// Configure locks the default display and disables application-driven rotation.
// The caller must fence every command to the same container incarnation.
func Configure(ctx context.Context, run Runner, id, orientation string) error {
	r, e := rotation(orientation)
	if e != nil || !containerID.MatchString(id) {
		return ErrWindow
	}
	for _, args := range [][]string{{"set-ignore-orientation-request", "true"}, {"user-rotation", "lock", r}} {
		if _, e = run(ctx, "/usr/bin/docker", append([]string{"exec", "--user", "0", id, "/system/bin/wm"}, args...)...); e != nil {
			return ErrWindow
		}
	}
	return Verify(ctx, run, id, orientation)
}
func Verify(ctx context.Context, run Runner, id, orientation string) error {
	r, e := rotation(orientation)
	if e != nil || !containerID.MatchString(id) {
		return ErrWindow
	}
	for _, q := range []struct{ cmd, want string }{{"user-rotation", "lock " + r}, {"get-ignore-orientation-request", "ignoreOrientationRequest true for displayId=0"}} {
		raw, e := run(ctx, "/usr/bin/docker", "exec", "--user", "0", id, "/system/bin/wm", q.cmd)
		if e != nil || len(raw) > 128 || strings.TrimSpace(string(raw)) != q.want {
			return ErrWindow
		}
	}
	return nil
}
