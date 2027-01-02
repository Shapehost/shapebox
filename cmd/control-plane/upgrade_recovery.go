package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/rebootpeer"
)

var errRebootObserver = errors.New("invalid installed recovery observer")

// Recovery uses a new, mutually exclusive stream on the new boot. The
// previous launch observer cannot be reused for a recovery decision.
type recoveryObserverFlags struct {
	requested          bool
	authorization, cli string
}

func (f *recoveryObserverFlags) register(flags *flag.FlagSet) {
	flags.Func("upgrade-recovery-observer-fd", "serve one supervised recovery on inherited socket 3", func(value string) error {
		if f.requested || value != "3" {
			return errRebootObserver
		}
		f.requested = true
		return nil
	})
	pin := func(dst *string) func(string) error {
		return func(value string) error {
			if *dst != "" || !rebootpeer.ValidDigest(value) {
				return errRebootObserver
			}
			*dst = value
			return nil
		}
	}
	flags.Func("upgrade-recovery-authorization-sha256", "independent digest of the interrupted authorization", pin(&f.authorization))
	flags.Func("upgrade-recovery-cli-sha256", "reviewed recovery executable digest", pin(&f.cli))
}

func (f recoveryObserverFlags) valid(launch, historical bool) bool {
	if !f.requested {
		return f.authorization == "" && f.cli == ""
	}
	return !launch && !historical && rebootpeer.ValidDigest(f.authorization) && rebootpeer.ValidDigest(f.cli) && f.cli != f.authorization
}

// Start only after prepareDatabase checked the runtime role and migration
// ledger and startup verified the normal node authority and TLS listeners.
// A disconnected installer cannot interfere with the node's normal service.
func (f recoveryObserverFlags) start(parent context.Context, db *sql.DB, p *rebootpeer.Peer) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer p.Close()
		// Waiting for the installer cannot consume its five-minute budget.
		// Keep the total observer lifetime bounded to seven minutes.
		hello, stop := context.WithTimeout(ctx, 90*time.Second)
		stream, err := p.Authenticate(hello, f.cli, true)
		stop()
		if err == nil {
			session, end := context.WithTimeout(ctx, 330*time.Second)
			defer end()
			_ = machines.ServeRebootObservation(session, db, stream, f.authorization, p.Live)
		}
	}()
	return func() { cancel(); <-done }
}

func (f recoveryObserverFlags) inherit() (*rebootpeer.Peer, error) {
	return rebootpeer.Inherit(os.NewFile(3, "installed recovery observer"))
}
