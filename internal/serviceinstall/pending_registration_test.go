//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func registrationFixture(t *testing.T) (pendingRegistration, Plan, []byte, string) {
	t.Helper()
	p := fixturePlan()
	issued := time.Now().Unix()
	a := pendingRegistration{review: strings.Repeat("a", 64), node: strings.Repeat("b", 32), id: strings.Repeat("c", 32), issued: issued, expires: issued + 120}
	config, err := json.Marshal(nodeclient.Config{ExpectedNodeID: a.node, ServerURL: "https://cp.example", ServerCAFile: p.ServerCA.Path, NodeCAFile: p.NodeCA.Path, StateDirectory: "/var/lib/shapebox-node", TicketFile: "/etc/shapebox-input/ticket"})
	if err != nil {
		t.Fatal(err)
	}
	p.HelperPreflight.SHA256 = hash(registrationPreflight(t, p))
	p.NodeConfig.SHA256 = hash(config)
	p.Digest = planHash(p)
	a.plan = p.Digest
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return a, p, config, dir
}

func registrationPreflight(t *testing.T, p Plan) []byte {
	t.Helper()
	raw, err := json.Marshal(p.Config.Installer)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func registrationJournal(t *testing.T, path string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func registrationFrame(a pendingRegistration, ticket, key []byte) []byte {
	b := make([]byte, 88)
	copy(b, "SBX-PND1")
	hex.Decode(b[8:72], []byte(a.review+a.node+a.id))
	binary.BigEndian.PutUint64(b[72:], uint64(a.issued))
	binary.BigEndian.PutUint64(b[80:], uint64(a.expires))
	m := hmac.New(sha256.New, key)
	m.Write(b)
	m.Write(ticket)
	return m.Sum(b)
}

func TestPendingRegistrationRefusals(t *testing.T) {
	for _, name := range []string{"expired", "future", "short lifetime", "long lifetime", "review", "node", "ticket ID", "plan", "config", "source", "noncanonical", "ticket", "tag", "key", "short", "trailing", "unsafe journal", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			a, p, config, dir := registrationFixture(t)
			ticket := []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
			key := make([]byte, 32)
			rand.Read(key)
			switch name {
			case "expired":
				a.issued -= 121
				a.expires -= 121
			case "future":
				a.issued += 60
				a.expires += 60
			case "short lifetime":
				a.expires = a.issued + 59
			case "long lifetime":
				a.expires = a.issued + 3601
			case "noncanonical":
				ticket[42] = 'B'
			case "source", "node":
				old, replacement := "/etc/shapebox-input/ticket", "/etc/foreign/ticket"
				if name == "node" {
					old, replacement = a.node, strings.Repeat("d", 32)
				}
				config = bytes.ReplaceAll(config, []byte(old), []byte(replacement))
				p.NodeConfig.SHA256 = hash(config)
				p.Digest = planHash(p)
				a.plan = p.Digest
			}
			frame := registrationFrame(a, ticket, key)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "review":
				a.review = strings.Repeat("e", 64)
			case "ticket ID":
				a.id = strings.Repeat("d", 32)
			case "plan":
				a.plan = strings.Repeat("d", 64)
			case "config":
				config = append(config, ' ')
			case "ticket":
				ticket[2] ^= 1
			case "tag":
				frame[119] ^= 1
			case "key":
				key[0] ^= 1
			case "short":
				frame = frame[:119]
			case "trailing":
				frame = append(frame, 0)
			case "unsafe journal":
				if err := os.Chmod(dir, 0750); err != nil {
					t.Fatal(err)
				}
			case "cancelled":
				cancel()
			}
			err := a.consume(ctx, p, config, ticket, frame, key, registrationJournal(t, dir), func(inputFile) error { t.Fatal("writer invoked"); return nil })
			if err == nil {
				t.Fatal("invalid input accepted")
			}
			for _, buf := range [][]byte{ticket, frame, key} {
				if !bytes.Equal(buf, make([]byte, len(buf))) {
					t.Fatal("private buffer retained")
				}
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatal("unexpected claim")
			}
		})
	}
}

func TestPendingRegistrationReplayAfterWriterFailure(t *testing.T) {
	a, p, config, dir := registrationFixture(t)
	ticket := bytes.Repeat([]byte{'A'}, 43)
	key := make([]byte, 32)
	rand.Read(key)
	frame := registrationFrame(a, ticket, key)
	var writes atomic.Int32
	write := func(inputFile) error { writes.Add(1); return errors.New("private writer details") }
	run := func(root *os.Root) error {
		return a.consume(t.Context(), p, config, bytes.Clone(ticket), bytes.Clone(frame), bytes.Clone(key), root, write)
	}
	results := make(chan error, 2)
	root := registrationJournal(t, dir)
	for range 2 {
		go func() { results <- run(root) }()
	}
	for range 2 {
		if <-results != ErrRecoveryRequired {
			t.Fatal("writer error exposed or replay accepted")
		}
	}
	root.Close()
	if run(registrationJournal(t, dir)) != ErrRecoveryRequired || writes.Load() != 1 {
		t.Fatal("replayed after failure")
	}
	claim, err := os.ReadFile(filepath.Join(dir, "registration.intent"))
	if err != nil || string(claim) != "v1 "+a.id+" claimed\n" {
		t.Fatal("unexpected durable claim")
	}
}

func TestPendingRegistrationPythonStaging(t *testing.T) {
	a, p, config, dir := registrationFixture(t)
	var raw [32]byte
	rand.Read(raw[:])
	defer clear(raw[:])
	stageRegistrationForTest(t, a, p, config, dir, base64.RawURLEncoding.EncodeToString(raw[:]))
}

// stageRegistrationForTest exercises the Python producer and the Go writer
// in separate processes. Only public attempt metadata is passed as arguments.
func stageRegistrationForTest(t *testing.T, a pendingRegistration, p Plan, config []byte, dir, token string) string {
	t.Helper()
	python := os.Getenv("SHAPEBOX_TEST_PYTHON")
	if python == "" {
		t.Skip("set SHAPEBOX_TEST_PYTHON to an absolute Python 3.12 executable")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("absolute Python executable required")
	}
	stage := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "testdata/pending_registration.py", stage,
		a.review, a.node, a.id, strconv.FormatInt(a.issued, 10), strconv.FormatInt(a.expires, 10))
	// The staging subprocess needs no database access or test credentials.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	keyR, keyW := pipe()
	frameR, frameW := pipe()
	ackR, ackW := pipe()
	ticketR, ticketW := pipe()
	cmd.ExtraFiles = []*os.File{keyR, frameW, ackR, ticketR}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	keyR.Close()
	frameW.Close()
	ackR.Close()
	ticketR.Close()
	if _, err := ticketW.WriteString(token); err != nil {
		t.Fatal("ticket pipe failed")
	}
	ticketW.Close()
	if _, err := keyW.Write(key); err != nil {
		t.Fatal(err)
	}
	keyW.Close()
	data, err := io.ReadAll(io.LimitReader(frameR, 164))
	defer clear(data)
	if err != nil || len(data) != 163 || string(data[:43]) != token {
		t.Fatal("staging handoff failed")
	}
	path := filepath.Join(t.TempDir(), "ticket")
	write := func(f inputFile) error {
		if !f.ticket || f.mode != 0600 || f.path != configRoot+"/ticket" {
			t.Fatal("unexpected installer input")
		}
		f.path = path
		return f.write()
	}
	retry, retryKey := bytes.Clone(data), bytes.Clone(key)
	defer clear(retry)
	defer clear(retryKey)
	root := registrationJournal(t, dir)
	if err := a.consume(ctx, p, config, data[:43], data[43:], key, root, write); err != nil {
		t.Fatal(err)
	}
	root.Close()
	if !bytes.Equal(data, make([]byte, len(data))) || !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("private buffers retained")
	}
	got, err := os.ReadFile(path)
	defer clear(got)
	if err != nil || !bytes.Equal(got, retry[:43]) {
		t.Fatal("installer output mismatch")
	}
	if _, err := ackW.Write([]byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal("staging cleanup failed")
	}
	if entries, err := os.ReadDir(filepath.Join(stage, "pending")); err != nil || len(entries) != 0 {
		t.Fatal("staging residue")
	}
	if err := a.consume(ctx, p, config, retry[:43], retry[43:], retryKey, registrationJournal(t, dir), func(inputFile) error { t.Fatal("successful claim replayed"); return nil }); err != ErrRecoveryRequired {
		t.Fatal("missing replay fence")
	}
	return path
}

func TestPendingRegistrationAmbiguousClaim(t *testing.T) {
	for _, name := range []string{"partial", "foreign", "cancel during write"} {
		t.Run(name, func(t *testing.T) {
			a, p, config, dir := registrationFixture(t)
			root := registrationJournal(t, dir)
			entry := "registration.intent"
			if name == "foreign" {
				entry = "unexpected"
			}
			if name != "cancel during write" {
				if err := root.WriteFile(entry, []byte("partial"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ticket := bytes.Repeat([]byte{'A'}, 43)
			key := make([]byte, 32)
			rand.Read(key)
			frame := registrationFrame(a, ticket, key)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			writes := 0
			err := a.consume(ctx, p, config, ticket, frame, key, root, func(inputFile) error {
				writes++
				cancel()
				return nil
			})
			if err != ErrRecoveryRequired {
				t.Fatal("ambiguous claim accepted")
			}
			data, err := root.ReadFile(entry)
			if err != nil {
				t.Fatal(err)
			}
			if name == "cancel during write" {
				if writes != 1 || string(data) != "v1 "+a.id+" claimed\n" {
					t.Fatal("lost claim on cancellation")
				}
			} else if writes != 0 || string(data) != "partial" {
				t.Fatal("existing entry changed")
			}
		})
	}
}

func TestPendingRegistrationJournalChanges(t *testing.T) {
	for _, name := range []string{"detached before claim", "detached during write", "claim replaced", "claim truncated", "claim rewritten", "claim linked", "extra entry"} {
		t.Run(name, func(t *testing.T) {
			a, p, config, dir := registrationFixture(t)
			root := registrationJournal(t, dir)
			detach := func() {
				old := filepath.Join(t.TempDir(), "old")
				if err := os.Rename(dir, old); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if name == "detached before claim" {
				detach()
			}
			ticket := bytes.Repeat([]byte{'A'}, 43)
			key := make([]byte, 32)
			rand.Read(key)
			frame := registrationFrame(a, ticket, key)
			err := a.consume(t.Context(), p, config, ticket, frame, key, root, func(inputFile) error {
				path := filepath.Join(dir, "registration.intent")
				switch name {
				case "detached before claim":
					t.Fatal("writer reached with detached journal")
				case "detached during write":
					detach()
				case "claim replaced":
					if err := os.Rename(path, filepath.Join(t.TempDir(), "old")); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte("v1 "+a.id+" claimed\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "claim truncated":
					if err := os.Truncate(path, 0); err != nil {
						t.Fatal(err)
					}
				case "claim rewritten":
					if err := os.WriteFile(path, []byte("v1 "+strings.Repeat("d", 32)+" claimed\n"), 0600); err != nil {
						t.Fatal(err)
					}
				case "claim linked":
					if err := os.Link(path, filepath.Join(t.TempDir(), "copy")); err != nil {
						t.Fatal(err)
					}
				case "extra entry":
					if err := root.WriteFile("foreign", nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			})
			if err != ErrRecoveryRequired {
				t.Fatal("journal change accepted")
			}
		})
	}
}

// Exit inside the credential writer without running defers. The parent
// reopens the installation journal and must leave the partial file alone.
func TestPendingRegistrationInterruptedWriter(t *testing.T) {
	a, p, config, dir := registrationFixture(t)
	ticket := bytes.Repeat([]byte{'A'}, 43)
	key := make([]byte, 32)
	rand.Read(key)
	frame := registrationFrame(a, ticket, key)
	const child = "SHAPEBOX_TEST_PENDING_WRITER_CHILD"
	if os.Getenv(child) == "1" {
		err := a.consume(t.Context(), p, config, ticket, frame, key, registrationJournal(t, "journal"), func(f inputFile) error {
			out, err := os.OpenFile("partial", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			if _, err := out.Write(f.data[:7]); err != nil {
				return err
			}
			os.Exit(23)
			return nil
		})
		t.Fatal("writer did not exit", err)
	}
	work := t.TempDir()
	dir = filepath.Join(work, "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestPendingRegistrationInterruptedWriter$")
	cmd.Dir = work
	// The child exits without running testing cleanups. Keep its temporary
	// fixture directories inside the parent-owned test tree.
	cmd.Env = append(os.Environ(), child+"=1", "TMPDIR="+work)
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatal("writer interruption failed", err)
	}
	err = a.consume(t.Context(), p, config, ticket, frame, key, registrationJournal(t, dir), func(inputFile) error { t.Fatal("writer replayed"); return nil })
	if err != ErrRecoveryRequired {
		t.Fatal("lost replay fence")
	}
	if b, err := os.ReadFile(filepath.Join(work, "partial")); err != nil || string(b) != "AAAAAAA" {
		t.Fatal("partial output changed")
	}
	if b, err := os.ReadFile(filepath.Join(dir, registrationIntent)); err != nil || string(b) != "v1 "+a.id+" claimed\n" {
		t.Fatal("missing intent")
	}
}
