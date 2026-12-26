package devcompose

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInitializationCanceledWithRealOwnership(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to hand off temporary volumes")
	}
	testCanceledHandoff(t, unix.Fchown)
}
