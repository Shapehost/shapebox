//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestINS01StopDecision(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	w := &ins01StopWatch{nonce: [32]byte{1}}
	other := &ins01StopWatch{nonce: [32]byte{2}}
	key := [32]byte(pub)
	raw := []byte("fixture")
	msg := w.stopMessage(raw)
	sig := ed25519.Sign(signer, msg)
	if !w.signed(key, msg, sig) || other.signed(key, msg, sig) ||
		w.signed(key, other.stopMessage(raw), sig) || w.signed(key, w.stopMessage([]byte("drift")), sig) ||
		w.signed(key, raw, ed25519.Sign(signer, raw)) || w.signed(key, msg, nil) {
		t.Fatal("stop decision lost its domain, body or watch binding")
	}
	key[0] ^= 1
	if w.signed(key, msg, sig) {
		t.Fatal("accepted a different owner")
	}
}

// Exercise the descriptor protocol separately from the service action.
// Both children exit on EOF. This test never controls an installed unit.
func TestINS01StopWatch(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(signer)
	key := [32]byte(pub)
	for _, name := range []string{"confirmed", "early", "no-exit", "helper", "helper-flight", "both", "directory", "queued", "cancel", "rearm", "unsigned", "bad-signature", "unverified", "redirect"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			child := func() (int, func()) {
				cmd := exec.CommandContext(t.Context(), "/bin/cat")
				in, err := cmd.StdinPipe()
				journalOK(t, err)
				journalOK(t, cmd.Start())
				t.Cleanup(func() {
					if cmd.ProcessState == nil {
						in.Close()
						_ = cmd.Wait()
					}
				})
				return cmd.Process.Pid, func() {
					journalOK(t, in.Close())
					journalOK(t, cmd.Wait())
				}
			}
			node, nodeExit := child()
			helper, helperExit := child()
			var live runningUpgradeUnits
			live.node.MainPID, live.nodeProcess.pid = node, node
			live.helper.MainPID, live.process.pid = helper, helper
			dir := t.TempDir()
			w, err := newINS01StopWatch(ctx, dir, live)
			journalOK(t, err)
			defer func() {
				if !w.closing.Load() {
					_ = w.close()
				}
			}()
			changed := func() {
				journalOK(t, os.WriteFile(filepath.Join(dir, "record"), []byte("changed"), 0600))
			}
			if !w.check(ins01StopWatching) {
				t.Fatal("lost original processes")
			}
			msg := w.stopMessage([]byte("descriptor fixture"))
			sig := ed25519.Sign(signer, msg)
			switch name {
			case "redirect":
				other := new(ins01StopWatch)
				if _, err := other.admit(w.window, nil, ins01StageBoundary{}, nil, admissionStop{}); err != ErrRecoveryRequired ||
					!w.used.Load() || other.used.Load() || w.window.Err() == nil {
					t.Fatal("redirect did not consume the original watch")
				}
			case "unsigned":
				w.used.Store(true)
				if w.check(ins01StopDispatch) {
					t.Fatal("unsigned watch entered dispatch")
				}
			case "bad-signature":
				w.used.Store(true)
				sig[0] ^= 1
				if w.dispatch(key, msg, sig) || w.window.Err() == nil {
					t.Fatal("invalid decision did not cancel the observation")
				}
			case "early":
				w.used.Store(true)
				nodeExit()
				if w.dispatch(key, msg, sig) {
					t.Fatal("accepted already queued exit")
				}
			default:
				w.used.Store(true)
				if !w.dispatch(key, msg, sig) {
					t.Fatal("could not enter dispatch")
				}
				switch name {
				case "helper-flight":
					helperExit()
				case "no-exit":
					if w.check(ins01StopExited) {
						t.Fatal("acknowledged live node")
					}
				case "both":
					nodeExit()
					helperExit()
					if w.check(ins01StopExited) {
						t.Fatal("node event hid helper exit")
					}
				case "rearm":
					if w.dispatch(key, msg, sig) {
						t.Fatal("allowed second dispatch")
					}
				case "cancel":
					cancel()
				default:
					nodeExit()
					if !w.check(ins01StopExited) || !w.check(ins01StopWatching) {
						t.Fatal("missed original node exit")
					}
					if name != "unverified" && !w.check(ins01StopVerified) {
						t.Fatal("lost verified exit")
					}
					switch name {
					case "helper":
						helperExit()
					case "directory", "queued":
						changed()
					}
				}
			}
			if name == "helper" || name == "helper-flight" || name == "directory" {
				select {
				case <-w.window.Done():
				case <-time.After(2 * time.Second):
					t.Fatal("loss did not cancel the observation")
				}
			}
			wantDigest := hash(msg)
			switch name {
			case "early", "unsigned", "bad-signature", "redirect":
				wantDigest = ""
			}
			if w.dispatchDigest != wantDigest {
				t.Fatal("dispatch evidence must match the one accepted decision")
			}
			result := w.close()
			if (result == nil) != (name == "confirmed") || w.close() != ErrRecoveryRequired || w.check(ins01StopWatching) {
				t.Fatal("wrong outcome or reused watch")
			}
		})
	}
}
