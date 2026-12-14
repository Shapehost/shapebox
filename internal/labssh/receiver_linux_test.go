//go:build labssh

// Package labssh exercises release-N staging in a disposable, offline Linux
// container. There is deliberately no non-test listener or remote target.
package labssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

const (
	size  = 32<<20 + 17
	cut   = 4 << 20
	token = "stage-synthetic-kernel"
)

// This script imports only the checkout's synthetic launcher fixture.
//
//go:embed testdata/launch.py
var launch string

func checkLaunch(t *testing.T, ctx context.Context, trial, stage string, acknowledged bool) {
	t.Helper()
	status := "unconfirmed"
	if acknowledged {
		status = "acknowledged"
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", launch, trial, stage, status)
	cmd.Env = []string{}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("launcher integration failed: %v: %s", err, output)
	}
}

// Run only the sender's checked, bounded pump. The pipe leads to OpenSSH.
const pump = `
import os,sys,time
sys.path.insert(0,"/fixture/scripts/lab")
from release_n_send import private_directory,pump
root,size,pin=sys.argv[1:]
with private_directory(root,0) as inputs:
    fd=os.open('kernel',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=inputs)
    try:
        pump(fd,os.fstat(fd),root,inputs,'kernel',int(size),pin,1,time.monotonic()+20)
    finally:
        os.close(fd)
`

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func key(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	_, k, err := ed25519.GenerateKey(nil)
	check(t, err)
	signer, err := ssh.NewSignerFromKey(k)
	check(t, err)
	return k, signer
}

type outcome struct {
	started    bool
	copied     int64
	receiverOK bool
}

// Accept one authenticated session and one literal request. No shell, PTY,
// forwarding, client-supplied paths, environment or other commands.
func receive(t *testing.T, ctx context.Context, listener *net.TCPListener, cfg *ssh.ServerConfig, stage, pin, trial string) outcome {
	var result outcome
	deadline, _ := ctx.Deadline()
	check(t, listener.SetDeadline(deadline))
	conn, err := listener.AcceptTCP()
	check(t, err)
	defer conn.Close()
	check(t, conn.SetDeadline(deadline))
	server, channels, global, err := ssh.NewServerConn(conn, cfg)
	if trial == "wrong host" || trial == "wrong client" {
		if err == nil {
			t.Fatal("untrusted peer accepted")
		}
		return result
	}
	check(t, err)
	defer server.Close()
	go ssh.DiscardRequests(global)
	request, ok := <-channels
	if !ok || request.ChannelType() != "session" {
		t.Fatal("expected session")
	}
	channel, requests, err := request.Accept()
	check(t, err)
	defer channel.Close()
	req, ok := <-requests
	if !ok || req.Type != "exec" || !req.WantReply {
		t.Fatal("expected exec")
	}
	if !bytes.Equal(req.Payload, ssh.Marshal(struct{ Command string }{token})) {
		check(t, req.Reply(false, nil))
		if trial != "wrong command" {
			t.Fatal("unexpected command")
		}
		return result
	}
	check(t, req.Reply(true, nil))
	child := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "/fixture/scripts/lab/release_n_stage.py",
		"--directory", stage, "--name", "kernel", "--bytes", fmt.Sprint(size), "--sha256", pin)
	var diagnostic bytes.Buffer
	child.Stderr = &diagnostic
	child.Env = []string{}
	input, err := child.StdinPipe()
	check(t, err)
	check(t, child.Start())
	result.started = true
	if trial == "interrupt" {
		result.copied, err = io.CopyN(input, channel, cut)
		conn.Close() // actual TCP loss while OpenSSH still has data to send
	} else {
		result.copied, err = io.Copy(input, channel)
	}
	input.Close()
	waitErr := child.Wait()
	result.receiverOK = waitErr == nil
	if trial == "interrupt" || trial == "existing" {
		reason := "destination exists"
		if trial == "interrupt" {
			check(t, err)
			reason = "incomplete input"
		}
		if child.ProcessState.ExitCode() != 2 || diagnostic.String() != "staging failed: "+reason+"\n" {
			t.Fatal("wrong receiver refusal", waitErr)
		}
		return result
	}
	check(t, err)

	check(t, waitErr)
	if trial == "lost acknowledgment" {
		// Receiver has published and exited successfully, but OpenSSH
		// never receives its exit-status request.
		conn.Close()
		return result
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
	check(t, err)
	return result
}

func TestOpenSSHStaging(t *testing.T) {
	interfaces, err := net.Interfaces()
	check(t, err)
	for _, path := range []string{"/tmp", "/root"} {
		var fs unix.Statfs_t
		check(t, unix.Statfs(path, &fs))
		if fs.Type != unix.TMPFS_MAGIC {
			t.Fatal("requires disposable tmpfs", path)
		}
	}
	if os.Geteuid() != 0 || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("requires offline Linux container with only loopback and disposable /tmp tmpfs")
	}
	root, err := os.MkdirTemp("/tmp", "labssh-")
	check(t, err)
	defer func() {
		check(t, os.RemoveAll(root))
		if _, err := os.Lstat(root); !os.IsNotExist(err) {
			t.Error("fixture residue")
		}
	}()
	inputs := filepath.Join(root, "inputs")
	check(t, os.Mkdir(inputs, 0700))
	file, err := os.OpenFile(filepath.Join(inputs, "kernel"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	check(t, err)
	digest := sha256.New()
	block := bytes.Repeat([]byte{0, 255, 42, 10}, 16384)
	out := io.MultiWriter(file, digest)
	for left := size; left > 0; left -= len(block) {
		_, err := out.Write(block[:min(len(block), left)])
		check(t, err)
	}
	check(t, file.Close())
	pin := fmt.Sprintf("%x", digest.Sum(nil))
	for _, trial := range []string{"wrong host", "wrong client", "wrong command", "interrupt", "existing", "lost acknowledgment", "changed input", "stale harness", "retry"} {
		t.Run(trial, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			dir, err := os.MkdirTemp(root, "attempt-")
			check(t, err)
			defer func() { check(t, os.RemoveAll(dir)) }()
			stage := filepath.Join(dir, "stage")
			check(t, os.Mkdir(stage, 0700))
			dest := filepath.Join(stage, "kernel")
			if trial == "existing" {
				check(t, os.WriteFile(dest, []byte("previous"), 0600))
			}
			client, keypair := key(t)
			if trial == "wrong client" {
				_, keypair = key(t)
			}
			_, host := key(t)
			identity, known := filepath.Join(dir, "identity"), filepath.Join(dir, "known_hosts")
			private, err := ssh.MarshalPrivateKey(client, "disposable")
			check(t, err)
			check(t, os.WriteFile(identity, pem.EncodeToMemory(private), 0600))
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
				if meta.User() != "fixture" || !bytes.Equal(pub.Marshal(), keypair.PublicKey().Marshal()) {
					return nil, fmt.Errorf("unknown fixture key")
				}
				return nil, nil
			}}
			cfg.AddHostKey(host)
			if trial == "wrong host" {
				_, host = key(t)
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			check(t, err)
			defer listener.Close()
			port := listener.Addr().(*net.TCPAddr).Port
			check(t, os.WriteFile(known, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, ssh.MarshalAuthorizedKey(host.PublicKey()))), 0600))
			command := token
			if trial == "wrong command" {
				command = "other"
			}
			clientCmd := exec.CommandContext(ctx, "/usr/bin/ssh", "-F", "/dev/null", "-4", "-T",
				"-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
				"-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
				"-oUserKnownHostsFile="+known, "-oUpdateHostKeys=no", "-i", identity,
				"-p", fmt.Sprint(port), "fixture@127.0.0.1", command)
			source := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", pump, inputs, fmt.Sprint(size), pin)
			source.Env, clientCmd.Env = []string{}, []string{}
			r, w, err := os.Pipe()
			check(t, err)
			defer r.Close()
			defer w.Close()
			clientCmd.Stdin, source.Stdout = r, w
			check(t, clientCmd.Start())
			defer func() {
				if clientCmd.ProcessState == nil {
					clientCmd.Process.Kill()
					clientCmd.Wait()
				}
			}()
			r.Close()
			check(t, source.Start())
			defer func() {
				if source.ProcessState == nil {
					source.Process.Kill()
					source.Wait()
				}
			}()
			w.Close()
			result := receive(t, ctx, listener, cfg, stage, pin, trial)
			clientErr, sourceErr := clientCmd.Wait(), source.Wait()
			check(t, ctx.Err())
			check(t, os.Remove(identity))
			check(t, os.Remove(known))
			entries, err := os.ReadDir(dir)
			check(t, err)
			if len(entries) != 1 || entries[0].Name() != "stage" {
				t.Fatal("unexpected attempt artifacts")
			}
			files, err := os.ReadDir(stage)
			check(t, err)
			acknowledged := sourceErr == nil && clientErr == nil
			if trial == "retry" || trial == "changed input" || trial == "stale harness" || trial == "lost acknowledgment" {
				if sourceErr != nil || acknowledged != (trial != "lost acknowledgment") || result != (outcome{true, size, true}) || len(files) != 1 {
					t.Fatal("unexpected publication status", sourceErr, clientErr, result)
				}
				f, err := os.Open(dest)
				check(t, err)
				defer f.Close()
				var st unix.Stat_t
				check(t, unix.Fstat(int(f.Fd()), &st))
				got := sha256.New()
				n, err := io.Copy(got, f)
				check(t, err)
				if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 || n != size || !bytes.Equal(got.Sum(nil), digest.Sum(nil)) {
					t.Fatal("bad staged file")
				}
				checkLaunch(t, ctx, trial, stage, acknowledged)
				return
			}
			if clientErr == nil || sourceErr == nil || result.receiverOK {
				t.Fatal("failure not propagated", result)
			}
			switch trial {
			case "existing":
				data, err := os.ReadFile(dest)
				check(t, err)
				if !result.started || len(files) != 1 || string(data) != "previous" {
					t.Fatal("existing destination changed")
				}
				checkLaunch(t, ctx, trial, stage, acknowledged)
			case "interrupt":
				if !result.started || result.copied != cut || len(files) != 0 {
					t.Fatal("interruption left files or failed too early", result)
				}
				checkLaunch(t, ctx, trial, stage, acknowledged)
			default:
				if result.started || len(files) != 0 {
					t.Fatal("unexpected receiver execution")
				}
			}
		})
	}
}
