package androidruntime

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise os/exec's pipe copy, which can select ReadFrom instead of Write.
func TestAndroidStartupCapture(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"exact_limit", maxCommandOutput},
		{"over_limit", maxCommandOutput + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			// Startup commands can emit diagnostics independently of stdout.
			script := `printf warning >&2; printf '%` + strconv.Itoa(tc.size) + `s' ''`
			got, err := (localRunner{}).Run(ctx, "/bin/sh", "-c", script)
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if tc.size == maxCommandOutput {
				if err != nil || string(got) != strings.Repeat(" ", tc.size) {
					t.Fatal("incomplete startup output", len(got), err)
				}
			} else if err != ErrUnconfirmed || got != nil {
				t.Fatal("oversize startup output was not refused", len(got), err)
			}
		})
	}
}
