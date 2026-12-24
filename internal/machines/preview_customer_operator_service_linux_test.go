package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only public client inputs and the expected approval cross into the gateway.
type operatorGatewayCase struct {
	Client  CustomerPreviewOperator
	Want    customerApproval
	UID     uint32
	Approve bool
	Silent  bool
}

func checkOperatorGateway(t *testing.T) {
	t.Helper()
	var c operatorGatewayCase
	if err := json.NewDecoder(os.Stdin).Decode(&c); err != nil || c.UID == 0 || uint32(os.Geteuid()) != c.UID {
		t.Fatal("invalid gateway fixture", err)
	}
	nonce := [32]byte{1}
	if c.Silent {
		// A client-side signature refusal would not prove no bytes escaped.
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: c.Client.Socket, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(append([]byte(customerQueryDomain), nonce[:]...)); err != nil {
			t.Fatal(err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		if n, err := conn.Read(one[:]); n != 0 || err != io.EOF && !errors.Is(err, unix.ECONNRESET) {
			t.Fatal("expected closed stream without a reply under exclusive custody", n, err)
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
	msg, encodeErr := c.Want.message(nonce)
	if err != nil || encodeErr != nil || got != c.Want || !ed25519.Verify(c.Client.Key[:], msg, sig) {
		t.Fatal("operator did not return the expected signed approval", err, encodeErr)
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
	for _, name := range []string{"valid", "floor", "peer", "same_uid", "assignment", "key", "custody"} {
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
				raw, err := json.Marshal(operatorGatewayCase{Client: client, Want: want, UID: uid, Approve: approve, Silent: silent})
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
				err = server.Start()
				must(stream.Close())
				must(err)
				err = server.Wait()
				must(ctx.Err())
				if approve {
					must(err)
				} else if server.ProcessState.ExitCode() != 1 || output.String() != "customer preview operator request refused\n" {
					t.Fatal("unexpected operator failure", err, output.String())
				}
			}
			lock, err := os.Open(path)
			must(err)
			defer lock.Close()
			if name == "custody" {
				must(unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
				request(false, true)
				must(unix.Flock(int(lock.Fd()), unix.LOCK_UN))
			}
			request(name == "valid" || name == "custody", false)
			must(unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		})
	}
}
