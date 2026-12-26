//go:build unix

package machines

import (
	"context"
	"os"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/hostpath"
)

func assignmentPinDirectory(dir string) bool {
	resolved, err := filepath.EvalSymlinks(dir)
	return err == nil && filepath.IsAbs(dir) && resolved == dir
}

func assignmentPinPaths(dir string) (string, string, error) {
	pre, err := hostpath.Join(dir, "predecessor")
	if err != nil {
		return "", "", ErrConflict
	}
	post, err := hostpath.Join(dir, "successor")
	if err != nil {
		return "", "", ErrConflict
	}
	return pre, post, nil
}

// One private directory per reviewed disclosure. The operator excludes
// competing writers and authenticates both inputs before retention. A failed
// write leaves the directory for review. Never retry or infer approval from
// the presence of a file.
func retainAssignmentPin(ctx context.Context, dir string, prior, current [32]byte) (err error) {
	if !pairedCustodyLive(ctx) || current == [32]byte{} || current == prior || !assignmentPinDirectory(dir) {
		return ErrConflict
	}
	pre, post, err := assignmentPinPaths(dir)
	if err != nil {
		return ErrConflict
	}
	dest := pre
	if prior != [32]byte{} {
		dest = post
	}
	d, err := openAssignmentDestination(ctx, dest)
	if err != nil {
		return ErrConflict
	}
	defer func() {
		if d.close() != nil || !pairedCustodyLive(ctx) {
			err = ErrConflict
		}
	}()
	var old *pairedPrivateFile
	if dest == post {
		old, err = openPairedPrivate(ctx, pre, 32, 32)
		if err != nil {
			return ErrConflict
		}
		defer old.close()
		if old.parent != d.parent || !coldInputMatches(ctx, old, &prior) {
			return ErrConflict
		}
	} else if _, err := os.Lstat(post); !os.IsNotExist(err) {
		return ErrConflict
	}
	if d.write(ctx, current[:]) != nil {
		return ErrConflict
	}
	// Exclusive creation changes the directory stamp. The destination
	// verified the original parent identity, mode and owner across creation.
	if old != nil {
		old.parent = d.parent
		if !coldInputMatches(ctx, old, &prior) {
			return ErrConflict
		}
	}
	if !coldInputMatches(ctx, &d.pairedPrivateFile, &current) || !assignmentPinDirectory(dir) {
		return ErrConflict
	}
	return nil
}

// The custodian specifies which phase is authorized outside the request.
// Buffer the result of use until this function succeeds. A missing successor
// never authorizes going back to the predecessor.
func withAssignmentPin(ctx context.Context, dir string, successor bool, use func([32]byte) error) error {
	if !pairedCustodyLive(ctx) || use == nil || !assignmentPinDirectory(dir) {
		return ErrConflict
	}
	firstPath, path, err := assignmentPinPaths(dir)
	if err != nil {
		return ErrConflict
	}
	pre, err := openPairedPrivate(ctx, firstPath, 32, 32)
	if err != nil {
		return ErrConflict
	}
	defer pre.close()
	var first, current [32]byte
	if readColdInput(ctx, pre, &first) != nil || first == [32]byte{} {
		return ErrConflict
	}

	var post *pairedPrivateFile
	current = first
	if successor {
		post, err = openPairedPrivate(ctx, path, 32, 32)
		if err != nil {
			return ErrConflict
		}
		defer post.close()
		if post.parent != pre.parent || readColdInput(ctx, post, &current) != nil || current == first || current == [32]byte{} {
			return ErrConflict
		}
	}
	intact := func() bool {
		if !assignmentPinDirectory(dir) {
			return false
		}
		if successor {
			if !coldInputMatches(ctx, post, &current) {
				return false
			}
		} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return false
		}
		return coldInputMatches(ctx, pre, &first)
	}
	if !intact() || use(current) != nil || !intact() {
		return ErrConflict
	}
	return nil
}
