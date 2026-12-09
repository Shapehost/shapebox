package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
)

type persistentCheckpointBackend interface {
	CaptureCheckpoint(context.Context, string, checkpoint.Compatibility) (*checkpointCapture, error)
	CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error)
	CheckpointExit(context.Context) (checkpoint.RuntimeIdentity, error)
}

// checkpointCapture owns read-only descriptors, never caller-selected paths.
// Close releases descriptors; retained capture files are intentionally not silently
// adopted or erased after an uncertain publication. The manager owns retirement.
type checkpointCapture struct {
	Network   *checkpoint.NetworkSnapshot
	Artifacts checkpoint.Artifacts
	files     [4]*os.File
}

func (c *checkpointCapture) Sources() checkpoint.Sources {
	return checkpoint.Sources{Root: c.files[0], Data: c.files[1], Memory: c.files[2], State: c.files[3]}
}
func (c *checkpointCapture) Close() error {
	var errs []error
	for i, f := range c.files {
		if f != nil {
			errs = append(errs, f.Close())
			c.files[i] = nil
		}
	}
	return errors.Join(errs...)
}
