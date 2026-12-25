//go:build integration && !unix

package machines

import (
	"context"
	"database/sql"
	"os/exec"
	"testing"
)

type restartStreams struct{}

func restartWitnessStreams(t *testing.T, _ *exec.Cmd, _ int) *restartStreams {
	t.Skip("restart witness requires Unix descriptor passing")
	return nil
}
func (*restartStreams) started() {}
func (*restartStreams) close()   {}
func (*restartStreams) serve(t *testing.T, _ context.Context, _ func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error), _ func()) {
	t.Fatal("no Unix witness streams")
}
func restartWitnessAuthority(t *testing.T, _ teardownAssignmentAnchor, _ [32]byte, _, _ int, _, _ *sql.DB) teardownAssignmentAuthority {
	t.Fatal("no Unix witness streams")
	return teardownAssignmentAuthority{}
}
