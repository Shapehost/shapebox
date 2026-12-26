//go:build linux

package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func upgradeAckFixture() upgradegrant.HeartbeatAck {
	return upgradegrant.HeartbeatAck{
		Version: 1, Node: commandTestNode, Invocation: strings.Repeat("a", 32),
		Generation: testQualificationObservation().SHA256, Sequence: 1,
		Pending: upgradegrant.Pending{Authorization: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)},
	}
}

func testUpgradeAckTarget(t *testing.T, dir string) upgradeAckTarget {
	t.Helper()
	state, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	return upgradeAckTarget{state, uint32(os.Geteuid()), uint32(os.Getegid())}
}

func TestPublishUpgradeAck(t *testing.T) {
	for _, name := range []string{
		"publish", "replay", "temp", "canceled", "invalid", "wrong_owner", "state_mode", "missing",
		"mode", "hardlink", "symlink", "fifo", "malformed", "mismatch", "replaced",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			must(os.Chmod(dir, 0700))
			d := testUpgradeAckTarget(t, dir)
			ack := upgradeAckFixture()
			raw, err := json.Marshal(ack.Pending)
			must(err)
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			final := filepath.Join(dir, upgradeAckName)
			tmp := filepath.Join(dir, upgradeAckTemp)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name != "missing" && name != "fifo" && name != "symlink" {
				if name == "malformed" {
					raw = append(raw, 'x')
				}
				must(os.WriteFile(marker, raw, 0400))
			}
			switch name {
			case "temp":
				must(os.WriteFile(tmp, []byte("retained"), 0400))
			case "replay":
				must(os.WriteFile(final, []byte("retained"), 0400))
			case "canceled":
				cancel()
			case "invalid":
				ack.Sequence = 0
			case "wrong_owner":
				d.uid++
			case "state_mode":
				must(os.Chmod(dir, 0750))
			case "mode":
				must(os.Chmod(marker, 0600))
			case "hardlink":
				must(os.Link(marker, marker+".other"))
			case "symlink":
				must(os.WriteFile(marker+".other", raw, 0400))
				must(os.Symlink(marker+".other", marker))
			case "fifo":
				must(unix.Mkfifo(marker, 0400))
			case "mismatch":
				ack.Pending.Plan = strings.Repeat("d", 64)
			}
			var barriers []string
			journalSyncHook = func(f *os.File) error {
				barriers = append(barriers, f.Name())
				if name == "replaced" && f.Name() == tmp {
					must(os.Rename(marker, marker+".old"))
					must(os.WriteFile(marker, raw, 0400))
				}
				return nil
			}
			defer func() { journalSyncHook = nil }()
			err = d.run(ctx, nil, ack, func(ctx context.Context, u *upgradeHeartbeat) error {
				return u.publish(ctx, ack, func() error { return nil })
			}, func(context.Context, upgradegrant.Publication) error { t.Fatal("unexpected confirmation"); return nil }, func(context.Context, upgradegrant.Publication, func() bool) error {
				t.Fatal("unexpected release")
				return nil
			})
			if name == "publish" {
				must(err)
				if len(barriers) != 2 || barriers[0] != tmp || barriers[1] != dir {
					t.Fatal("expected file then directory sync")
				}
				st, err := lstatJournalAt(d.state, upgradeAckName)
				must(err)
				published, err := os.ReadFile(final)
				must(err)
				got, ok := upgradegrant.ParseHeartbeatAck(published)
				if !d.validFile(upgradeAckName, st) || !ok || got != ack || !d.absent(upgradeAckTemp) {
					t.Fatal("incorrect published acknowledgement")
				}
				unchanged, err := os.ReadFile(marker)
				must(err)
				if !bytes.Equal(unchanged, raw) {
					t.Fatal("pending bytes changed")
				}
				return
			}
			if !errors.Is(err, errUpgradeAck) || (name != "replay" && !d.absent(upgradeAckName)) {
				t.Fatal("unsafe publication")
			}
			if name == "replaced" {
				if len(barriers) != 1 || d.absent(upgradeAckTemp) {
					t.Fatal("expected interrupted publication evidence")
				}
			} else if name != "temp" && !d.absent(upgradeAckTemp) {
				t.Fatal("unexpected temporary record")
			}
			if name == "replay" || name == "temp" {
				file := final
				if name == "temp" {
					file = tmp
				}
				b, err := os.ReadFile(file)
				must(err)
				if string(b) != "retained" {
					t.Fatal("prior evidence replaced")
				}
			}
		})
	}
}

func TestFirstUpgradeHeartbeat(t *testing.T) {
	for _, name := range []string{
		"missing_wait", "release_unchecked", "release_closed", "release_denied", "release_canceled", "release_ack", "release_marker", "release_identity",
		"release_lock", "release_revoked", "release_revocation_file", "release_rotation", "release_temp",
		"exchange_before_send", "send_error", "sync_error_at_file_sync", "sync_error_at_directory_sync", "missing_sender",
		"accepted", "marker_exchange", "wrong_invocation", "wrong_state", "existing",
		"revoked_at_file_sync", "rotated_at_file_sync", "revoked_at_directory_sync", "rotated_at_directory_sync",
		"identity_before_post", "identity_after_post",
		"identity_changed_at_file_sync", "identity_changed_at_directory_sync",
		"identity_missing_at_file_sync", "identity_missing_at_directory_sync",
		"identity_replaced_at_file_sync", "identity_replaced_at_directory_sync",
		"lock_lost", "lock_shared", "lock_nonempty", "revocation_file",
		"lock_lost_at_file_sync", "lock_lost_at_directory_sync",
		"revocation_file_at_file_sync", "revocation_file_at_directory_sync",
	} {
		t.Run(name, func(t *testing.T) {
			ack := upgradeAckFixture()
			raw, err := json.Marshal(ack.Pending)
			if err != nil {
				t.Fatal(err)
			}
			var posts, notifications, waits atomic.Int32
			markers := make(chan string, 1)
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/nodes/qualification/challenge" {
					if name != "accepted" || notifications.Load() != 1 || waits.Load() != 1 {
						t.Error("qualification started despite failed publication")
					}
					http.Error(w, "deferred", http.StatusServiceUnavailable)
					return
				}
				if r.URL.Path != "/v1/nodes/heartbeat" || posts.Add(1) != 1 {
					t.Error("unexpected request")
					http.Error(w, "unexpected", http.StatusBadRequest)
					return
				}
				if name == "identity_after_post" {
					if err := os.Remove(filepath.Join(filepath.Dir(<-markers), upgradeIdentityName)); err != nil {
						t.Error(err)
					}
				}
				if name == "marker_exchange" {
					marker := <-markers
					if os.Rename(marker, marker+".old") != nil || os.WriteFile(marker, raw, 0400) != nil {
						t.Error("could not exchange marker")
					}
				}
				json.NewEncoder(w).Encode(map[string]any{
					"id": ack.Node, "state": "Validating", "sequence": ack.Sequence,
					"capabilities": map[string]any{"host_generation_sha256": ack.Generation, "service_upgrade": ack.Pending},
				})
			}))
			c := open()
			defer c.Close()
			c.cfg.HelperSocket, c.cfg.AutoQualification = "/fixture", true
			c.SetHelperProbe(func(context.Context, string) (string, error) { return "PreflightPassed", nil })
			c.SetQualificationHelpers(func(context.Context, string) (hostruntime.GenerationObservation, error) {
				if name == "identity_before_post" {
					if err := os.WriteFile(filepath.Join(dir, upgradeIdentityName), []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return testQualificationObservation(), nil
			}, c.qualificationSmoke)
			t.Setenv("INVOCATION_ID", ack.Invocation)
			dropLock := func() {
				t.Helper()
				if err := unix.Flock(int(c.lock.Fd()), unix.LOCK_UN); err != nil {
					t.Fatal(err)
				}
			}
			markRevoked := func() {
				t.Helper()
				// Even a dangling entry must prevent a clean-state observation.
				if err := os.Symlink("missing", filepath.Join(dir, revocationFile)); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "lock_lost":
				dropLock()
			case "lock_shared":
				if err := unix.Flock(int(c.lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			case "lock_nonempty":
				if err := c.lock.Truncate(1); err != nil {
					t.Fatal(err)
				}
			case "revocation_file":
				markRevoked()
			case "wrong_invocation":
				t.Setenv("INVOCATION_ID", strings.Repeat("f", 32))
			case "wrong_state":
				dir = t.TempDir()
				if err := os.Chmod(dir, 0700); err != nil {
					t.Fatal(err)
				}
			case "existing":
				if err := os.WriteFile(filepath.Join(dir, upgradeAckName), []byte("existing"), 0400); err != nil {
					t.Fatal(err)
				}
			}
			d := testUpgradeAckTarget(t, dir)
			marker := filepath.Join(dir, ServiceUpgradePendingFile)
			if err := os.WriteFile(marker, raw, 0400); err != nil {
				t.Fatal(err)
			}
			markers <- marker
			atFile := strings.HasSuffix(name, "_file_sync")
			atDirectory := strings.HasSuffix(name, "_directory_sync")
			injected := false
			if atFile || atDirectory {
				journalSyncHook = func(f *os.File) error {
					if injected || !(atFile && f.Name() == filepath.Join(dir, upgradeAckTemp) || atDirectory && f == d.state) {
						return nil
					}
					if !c.mu.TryLock() {
						t.Fatal("publication sync held the client mutex")
					}
					defer c.mu.Unlock()
					injected = true
					identity := filepath.Join(dir, upgradeIdentityName)
					switch {
					case strings.HasPrefix(name, "sync_error_"):
						return unix.EIO
					case strings.HasPrefix(name, "identity_changed_"):
						if err := os.WriteFile(identity, []byte("{}"), 0600); err != nil {
							t.Fatal(err)
						}
					case strings.HasPrefix(name, "identity_missing_"):
						if err := os.Remove(identity); err != nil {
							t.Fatal(err)
						}
					case strings.HasPrefix(name, "identity_replaced_"):
						data, err := os.ReadFile(identity)
						defer clear(data)
						if err != nil || os.Remove(identity) != nil || os.WriteFile(identity, data, 0600) != nil {
							t.Fatal("could not exchange identity")
						}
					case strings.HasPrefix(name, "lock_lost_"):
						dropLock()
					case strings.HasPrefix(name, "revocation_file_"):
						markRevoked()
					case strings.HasPrefix(name, "revoked_"):
						c.revoked = true
					default:
						c.state.CertificatePEM = []byte("changed certificate")
					}
					return nil
				}
				defer func() { journalSyncHook = nil }()
			}
			var sent upgradegrant.Publication
			notify := func(ctx context.Context, p upgradegrant.Publication) error {
				sent = p
				if notifications.Add(1) != 1 || posts.Load() != 1 || !c.mu.TryLock() {
					t.Fatal("invalid confirmation order or mutex held")
				}
				c.mu.Unlock()
				st, e := lstatJournalAt(d.state, upgradeAckName)
				if e != nil || p.Ack != ack || p.Device != uint64(st.Dev) || p.Inode != st.Ino || p.ChangedSec != int64(st.Ctim.Sec) || p.ChangedNsec != int64(st.Ctim.Nsec) || p.Size != st.Size || !p.Valid() {
					t.Fatal("incorrect publication stamp")
				}
				if name == "send_error" {
					return unix.EPIPE
				}
				return nil
			}
			if name == "missing_sender" {
				notify = nil
			}
			send := c.heartbeat
			if name == "exchange_before_send" {
				send = func(ctx context.Context, u *upgradeHeartbeat) error {
					confirm := u.confirm
					u.confirm = func(step context.Context, check func() error) error {
						path := filepath.Join(dir, upgradeAckName)
						raw, e := os.ReadFile(path)
						if e != nil || os.Rename(path, path+".old") != nil || os.WriteFile(path, raw, 0400) != nil {
							t.Fatal("exchange failed")
						}
						return confirm(step, check)
					}
					return c.heartbeat(ctx, u)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			await := func(step context.Context, p upgradegrant.Publication, intact func() bool) error {
				if step != ctx || waits.Add(1) != 1 || notifications.Load() != 1 || p != sent || !c.mu.TryLock() {
					t.Fatal("unexpected release wait")
				}
				err := func() error {
					defer c.mu.Unlock()
					switch name {
					case "release_closed":
						return unix.EPIPE
					case "release_denied":
						return unix.EACCES
					case "release_canceled":
						cancel()
					case "release_ack", "release_marker", "release_identity":
						file := map[string]string{"release_ack": upgradeAckName, "release_marker": ServiceUpgradePendingFile, "release_identity": upgradeIdentityName}[name]
						path := filepath.Join(dir, file)
						mode := os.FileMode(0400)
						if file == upgradeIdentityName {
							mode = 0600
						}
						b, e := os.ReadFile(path)
						defer clear(b)
						if e != nil || os.Rename(path, path+".old") != nil || os.WriteFile(path, b, mode) != nil {
							t.Fatal("exchange failed")
						}
					case "release_lock":
						dropLock()
					case "release_revoked":
						c.revoked = true
						return unix.EPIPE
					case "release_revocation_file":
						markRevoked()
					case "release_rotation":
						c.state.CertificatePEM = []byte("changed certificate")
					case "release_temp":
						if err := os.WriteFile(filepath.Join(dir, upgradeAckTemp), nil, 0400); err != nil {
							t.Fatal(err)
						}
					}
					return nil
				}()
				if err != nil || name == "release_unchecked" {
					return err
				}
				if !intact() {
					return errUpgradeAck
				}
				return nil
			}
			if name == "missing_wait" {
				await = nil
			}
			err = d.run(ctx, c, ack, send, notify, await)
			if strings.HasPrefix(name, "release_") {
				want := errUpgradeHeartbeat
				if name == "release_revoked" {
					want = ErrNodeRevoked
				}
				if !errors.Is(err, want) || HeartbeatAccepted(err) || posts.Load() != 1 || notifications.Load() != 1 || waits.Load() != 1 || d.absent(upgradeAckName) {
					t.Fatalf("unexpected release result: %v", err)
				}
				return
			}
			if (waits.Load() == 1) != (name == "accepted") {
				t.Fatal("unexpected wait count")
			}
			if name == "exchange_before_send" {
				if notifications.Load() != 0 || posts.Load() != 1 || !errors.Is(err, errUpgradeHeartbeat) || d.absent(upgradeAckName) {
					t.Fatal("confirmed replacement or failed before publication")
				}
				return
			}
			if name == "send_error" {
				if notifications.Load() != 1 || !errors.Is(err, errUpgradeHeartbeat) || HeartbeatAccepted(err) || d.absent(upgradeAckName) || !d.absent(upgradeAckTemp) {
					t.Fatal("lost publication evidence or retried confirmation")
				}
				return
			}
			if (notifications.Load() == 1) != (name == "accepted") {
				t.Fatal("unexpected publication confirmation count")
			}
			if atFile || atDirectory {
				want := errUpgradeHeartbeat
				if strings.HasPrefix(name, "revoked_") {
					want = ErrNodeRevoked
				}
				if !injected || !errors.Is(err, want) || posts.Load() != 1 || HeartbeatAccepted(err) {
					t.Fatalf("identity changed during publication, got %v", err)
				}
				// Retain the uncertain record at the name reached before
				// the change. Never advance to qualification.
				if d.absent(upgradeAckTemp) != atDirectory || d.absent(upgradeAckName) != atFile {
					t.Fatal("wrong publication boundary after identity change")
				}
				return
			}
			if name == "accepted" {
				b, readErr := os.ReadFile(filepath.Join(dir, upgradeAckName))
				got, ok := upgradegrant.ParseHeartbeatAck(b)
				if !HeartbeatAccepted(err) || posts.Load() != 1 || readErr != nil || !ok || got != ack {
					t.Fatalf("missing accepted heartbeat acknowledgement: %v", err)
				}
				return
			}
			var wantPosts int32
			if name == "marker_exchange" || name == "identity_after_post" {
				wantPosts = 1
			}
			if err == nil || posts.Load() != wantPosts || !d.absent(upgradeAckTemp) ||
				(name != "existing" && !d.absent(upgradeAckName)) {
				t.Fatal("unexpected heartbeat or publication")
			}
		})
	}
}
