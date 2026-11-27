package release

import (
	"os"
)

// ExtractError reports the filesystem step of an extraction that failed, for
// example a write refused with ENOSPC or a failed fsync or rename. Unwrap gives the
// underlying error, so errors.Is(e, unix.ENOSPC) holds for a full filesystem.
//
// Unless Published is true, nothing is visible at the destination and the
// invocation's private staging directory has been removed, so the same extraction
// can simply be retried. Published is true only when the destination directory
// fsync failed after the rename and the tree could not be moved back: the
// destination then holds the complete, verified tree, but its directory entry may
// not be durable. A caller must inspect that outcome rather than retry in place.
type ExtractError struct {
	Op        string
	Published bool
	Err       error
}

func (e *ExtractError) Error() string {
	s := "release extract " + e.Op + ": " + e.Err.Error()
	if e.Published {
		s += " (complete tree left at destination)"
	}
	return s
}
func (e *ExtractError) Unwrap() error { return e.Err }

// extractFault is the test-only fault-injection seam for extraction. Production code
// never sets it, so every step runs exactly as without it. When set, it is called
// before each filesystem step (op names as in ExtractError.Op, name the staged path)
// and a non-nil result is reported as that step's failure.
var extractFault func(op, name string) error

// step runs one filesystem step of extraction and types its failure.
func step(op, name string, f func() error) error {
	if extractFault != nil {
		if e := extractFault(op, name); e != nil {
			return &ExtractError{Op: op, Err: e}
		}
	}
	if e := f(); e != nil {
		return &ExtractError{Op: op, Err: e}
	}
	return nil
}

// extractWriter types write failures of one staged file and exposes each write to
// the fault seam. Read-side errors (cancellation, archive damage) pass through
// io.Copy untyped.
type extractWriter struct {
	f    *os.File
	name string
}

func (w extractWriter) Write(b []byte) (int, error) {
	if extractFault != nil {
		if e := extractFault("write", w.name); e != nil {
			return 0, &ExtractError{Op: "write", Err: e}
		}
	}
	n, e := w.f.Write(b)
	if e != nil {
		return n, &ExtractError{Op: "write", Err: e}
	}
	return n, nil
}
