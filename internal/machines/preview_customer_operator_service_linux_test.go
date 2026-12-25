package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only public client inputs and the expected approval cross into the gateway.
type operatorGatewayCase struct {
	Client   CustomerPreviewOperator
	Want     customerApproval
	Previous *customerApproval
	UID      uint32
	Approve  bool
	Silent   bool
	KeepOpen bool
}

func checkOperatorGateway(t *testing.T) {
	t.Helper()
	var c operatorGatewayCase
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil || c.UID == 0 || uint32(os.Geteuid()) != c.UID {
		t.Fatal("invalid gateway fixture", err)
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	if c.Silent {
		// A client-side signature refusal would not prove no bytes escaped.
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.Client.Socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(append([]byte(customerQueryDomain), nonce[:]...)); err != nil {
			t.Fatal(err)
		}
		if !c.KeepOpen {
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		var one [1]byte
		if n, err := conn.Read(one[:]); n != 0 || err != io.EOF && !errors.Is(err, unix.ECONNRESET) {
			t.Fatal("expected closed stream without a reply", n, err)
		}
		return
	}
	got, sig, err := c.Client.fetch(t.Context(), nonce)
	if !c.Approve {
		if err != ErrConflict || got != (customerApproval{}) || sig != nil {
			t.Fatal("expected refusal without approval", err)
		}
		return
	}
	authority := customerAuthority{Key: c.Client.Key, MinimumInvalidThrough: c.Client.MinimumInvalidThrough, Fetch: c.Client.fetch}
	if err != nil || got != c.Want || !authority.accepts(nonce, c.Want, got, sig) {
		t.Fatal("operator did not return the expected signed approval", err)
	}
	if c.Previous != nil && authority.accepts(nonce, *c.Previous, got, sig) {
		t.Fatal("replacement approval authorized the withdrawn assignment")
	}
}

func TestCustomerPreviewOperatorService(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_OPERATOR_GATEWAY") == "1" {
		checkOperatorGateway(t)
		return
	}
	cli := os.Getenv("SHAPEBOX_TEST_OPERATOR_CLI")
	if cli == "" {
		t.Skip("requires the isolated Linux CLI fixture")
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(cli) {
		t.Fatal("requires a root fixture supervisor and absolute CLI path")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The root supervisor creates the socket and passes the accepted
	// stream as stdin, just like a service manager with per-connection activation.
	const operator, gateway = 61021, 61022
	t.Setenv("TMPDIR", "/tmp")
	for _, name := range []string{"valid", "floor", "peer", "same_uid", "assignment", "key", "custody", "missing_eof", "withdrawal"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			uid, peer := uint32(gateway), uint32(gateway)
			switch name {
			case "peer":
				peer++
			case "same_uid":
				uid, peer = operator, operator
			}
			path, pin, cfg, record := customerOperatorFixture(t, peer)
			floor := cfg.InvalidThrough
			want := customerApproval{
				Installation: cfg.Scope.Installation, Project: cfg.Scope.Project, BindingID: record.BindingID,
				Assignment: record.Assignment.commitment(record.BindingID), Receipt: record.Receipt,
				Generation: record.Assignment.Generation, InvalidThrough: floor,
			}
			// Keep the client floor unchanged so a stale server reply would pass.
			client := CustomerPreviewOperator{Key: cfg.PublicKey, MinimumInvalidThrough: floor}
			switch name {
			case "floor":
				floor++
			case "assignment":
				record.Assignment.Revision[0] ^= 1
				writeCustomerOperatorJSON(t, cfg.AssignmentFile, record)
			case "key":
				_, key, err := ed25519.GenerateKey(nil)
				must(err)
				defer clear(key)
				must(os.WriteFile(cfg.SeedFile, key[:ed25519.SeedSize], 0600))
			}
			dir := filepath.Dir(path)
			parent := filepath.Dir(dir)
			if filepath.Dir(parent) != "/tmp" {
				t.Fatal("unexpected test directory layout")
			}
			for _, file := range []string{path, cfg.AssignmentFile, cfg.SeedFile, dir} {
				must(os.Chown(file, operator, operator))
			}
			must(os.Chmod(parent, 0711))
			client.Socket = filepath.Join(parent, "op")
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: client.Socket, Net: "unix"})
			must(err)
			defer l.Close()
			must(os.Chmod(client.Socket, 0600))
			must(os.Chown(client.Socket, int(uid), int(uid)))

			var previous *customerApproval
			request := func(approve, silent bool) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				deadline, _ := ctx.Deadline()
				must(l.SetDeadline(deadline))
				command := func(user uint32, binary string, args ...string) *exec.Cmd {
					cmd := exec.CommandContext(ctx, binary, args...)
					cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: user, Gid: user}}
					cmd.Dir = "/tmp"
					cmd.Env = []string{"GORACE=atexit_sleep_ms=0"}
					return cmd
				}
				raw, err := json.Marshal(operatorGatewayCase{Client: client, Want: want, Previous: previous, UID: uid, Approve: approve, Silent: silent, KeepOpen: silent && name == "missing_eof"})
				must(err)
				gw := command(uid, exe, "-test.run=^TestCustomerPreviewOperatorService$")
				gw.Env = append(gw.Env, "SHAPEBOX_TEST_OPERATOR_GATEWAY=1")
				gw.Stdin = bytes.NewReader(raw)
				var log bytes.Buffer
				gw.Stdout, gw.Stderr = &log, &log
				must(gw.Start())
				defer func() {
					if err := gw.Wait(); err != nil {
						t.Errorf("gateway: %v, %s", err, log.String())
					}
				}()
				conn, err := l.AcceptUnix()
				must(err)
				stream, err := conn.File()
				must(conn.Close())
				must(err)
				server := command(operator, cli, "preview-operator", "answer", "--review", path,
					"--review-sha256", hex.EncodeToString(pin[:]), "--minimum-invalid-through", strconv.FormatInt(floor, 10))
				var output bytes.Buffer
				server.Stdin, server.Stdout, server.Stderr = stream, &output, &output
				started := time.Now()
				err = server.Start()
				must(stream.Close())
				must(err)
				err = server.Wait()
				must(ctx.Err())
				if name == "missing_eof" && silent && time.Since(started) < 2*time.Second {
					t.Fatal("operator refused a complete challenge before the read deadline")
				}
				if approve {
					must(err)
				} else if server.ProcessState.ExitCode() != 1 || output.String() != "customer preview operator request refused\n" {
					t.Fatal("unexpected operator failure", err, output.String())
				}
			}
			lock, err := os.Open(path)
			must(err)
			defer lock.Close()
			acquire := func() { must(unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)) }
			release := func() { must(unix.Flock(int(lock.Fd()), unix.LOCK_UN)) }
			switch name {
			case "missing_eof":
				// Leave a complete challenge open through the operator deadline.
				// The same review must still work on a fresh stream.
				request(false, true)
				acquire()
				release()
				request(true, false)
			case "custody":
				acquire()
				request(false, true)
				release()
				request(true, false)
			case "withdrawal":
				if want.Generation != 4 || floor != 3 {
					t.Fatal("expected a generation four approval above floor three")
				}
				oldConfig, oldRecord, oldPin := cfg, record, pin
				request(true, false)

				// The service manager retains the floor outside the files.
				// Unlock before probing so contention cannot explain refusal.
				acquire()
				floor = 4
				release()
				request(false, true)

				// Rewrite in place so the exclusive lock still covers the
				// named review. The gateway sends only a fresh nonce.
				acquire()
				record.Assignment.Generation = 5
				record.Assignment.Revision[0]++
				record.BindingID = strings.Repeat("c", 32)
				record.Receipt[0]++
				cfg.Scope.Generation, cfg.Scope.Binding = 5, record.BindingID
				cfg.InvalidThrough = floor
				cfg.AssignmentSHA256 = writeCustomerOperatorJSON(t, cfg.AssignmentFile, record)
				pin = writeCustomerOperatorJSON(t, path, cfg)
				release()
				// Keep the gateway's original floor so stale scope rejection
				// cannot be attributed to an updated client configuration.
				oldApproval := want
				previous = &oldApproval
				want.BindingID, want.Receipt = record.BindingID, record.Receipt
				want.Assignment = record.Assignment.commitment(record.BindingID)
				want.Generation, want.InvalidThrough = 5, floor
				request(true, false)

				acquire()
				if writeCustomerOperatorJSON(t, cfg.AssignmentFile, oldRecord) != oldConfig.AssignmentSHA256 ||
					writeCustomerOperatorJSON(t, path, oldConfig) != oldPin {
					t.Fatal("restored files differ from original review")
				}
				pin = oldPin
				release()
				request(false, true)
			default:
				request(name == "valid", false)
			}
			acquire()
		})
	}
}
