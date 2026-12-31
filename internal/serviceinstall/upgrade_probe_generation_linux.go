//go:build linux && (!integration || !ins01vm || !ins01cycle || !ins01eligible || !ins01launch)

package serviceinstall

import (
	"context"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func runningHelperGeneration(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
	return sampleHelperGeneration(ctx, pid)
}
