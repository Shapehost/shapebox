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

// Configure pins the default display to user rotation. A locked user
// preference alone can be ignored on displays without automatic rotation.
// The caller must fence every command to the same container incarnation.
func Configure(ctx context.Context, run Runner, id, orientation string) error {
	r, e := rotation(orientation)
	if e != nil || !containerID.MatchString(id) {
		return ErrWindow
	}
	for _, args := range [][]string{
		{"set-ignore-orientation-request", "true"},
		{"fixed-to-user-rotation", "enabled"},
		{"user-rotation", "lock", r},
	} {
		if ctx.Err() != nil {
			return ErrWindow
		}
		if _, e = run(ctx, "/usr/bin/docker", append([]string{"exec", "--user", "0", id, "/system/bin/wm"}, args...)...); e != nil || ctx.Err() != nil {
			return ErrWindow
		}
	}
	return Verify(ctx, run, id, orientation)
}

// Verify is read-only. Require all three policies for the default display.
func Verify(ctx context.Context, run Runner, id, orientation string) error {
	r, e := rotation(orientation)
	if e != nil || !containerID.MatchString(id) {
		return ErrWindow
	}
	for _, q := range []struct{ cmd, want string }{
		{"user-rotation", "lock " + r},
		{"get-ignore-orientation-request", "ignoreOrientationRequest true for displayId=0"},
		{"fixed-to-user-rotation", "enabled"},
	} {
		if ctx.Err() != nil {
			return ErrWindow
		}
		raw, e := run(ctx, "/usr/bin/docker", "exec", "--user", "0", id, "/system/bin/wm", q.cmd)
		if e != nil || ctx.Err() != nil || len(raw) > 128 || strings.TrimSpace(string(raw)) != q.want {
			return ErrWindow
		}
	}
	return nil
}
