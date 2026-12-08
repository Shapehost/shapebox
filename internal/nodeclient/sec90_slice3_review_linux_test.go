//go:build linux

package nodeclient

// SEC-90 slice 3 review (rv998): openClient checks the state directory's
// mode on the descriptor it pinned. Dropping that check passed every
// nodeclient test: no fixture opened a client on a state directory that
// its group or others can reach.

import (
	"errors"
	"os"
	"sync"
	"testing"
)

func TestSEC90OpenClientRefusesNonPrivateState(t *testing.T) {
	for _, c := range []struct {
		name  string
		mode  os.FileMode
		moved bool
	}{
		{name: "group-readable", mode: 0o750},
		{name: "other-searchable", mode: 0o701},
		{name: "group-writable", mode: 0o770},
		// The pinned directory is not private but the one now at its path
		// is: only a check on the descriptor refuses.
		{name: "pinned-not-private", mode: 0o750, moved: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			open, _ := commandClientFixture(t, httpHandlerFunc(t, nil))
			client := open()
			cfg := client.cfg
			client.Close()
			state := cfg.StateDirectory
			if c.moved {
				var once sync.Once
				stateRootOpenedHook = func(root *os.File) {
					if root.Name() != state {
						return
					}
					once.Do(func() {
						if err := os.Rename(state, state+"-opened"); err != nil {
							t.Error(err)
							return
						}
						if err := os.Chmod(state+"-opened", c.mode); err != nil {
							t.Error(err)
						}
						if err := os.Mkdir(state, 0o700); err != nil {
							t.Error(err)
						}
					})
				}
				defer func() { stateRootOpenedHook = nil }()
			} else if err := os.Chmod(state, c.mode); err != nil {
				t.Fatal(err)
			}
			got, err := Open(cfg)
			if err == nil {
				got.Close()
			}
			if !errors.Is(err, errUnsafeStateDirectory) {
				t.Errorf("Open on a state directory of mode %o: %v", c.mode, err)
			}
		})
	}
}
