//go:build linux

package nodeclient

// SEC-90 slice 3. The node agent's state-root records (the identity and its
// lock, the revocation marker, the security floor and the pending upgrade
// record, the certificate recovery receipt and its archive, the exec
// retention watermark and the exec retirement journal) are created, read,
// renamed, linked, removed and fsynced below the state directory pinned once
// per operation (pinStateRoot). The writers race in writer mode and the
// readers in reader mode; each operation is checked with the pinned state
// directory moved away inside the call (stateRootOpenedHook), with a
// descriptor count with the garbage collector off, and its barriers are
// traced through journalSyncHook.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
	"github.com/ccycv/agents-cloud/internal/machines"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"github.com/ccycv/agents-cloud/internal/securityepoch"
)

// sec90StateRefused is the typed refusal of a state-root operation.
func sec90StateRefused(err error) bool {
	for _, want := range []error{errStateSecretNotPrivate, errStateSecretOwner, errStateSecretChanged, errStateSecretSize} {
		if errors.Is(err, want) {
			return true
		}
	}
	return sec65Refused(err)
}

// sec90ExecRetirement is a valid exec retirement journal for the client's
// node.
func sec90ExecRetirement(c *Client) machines.ExecRetirement {
	command := nodeExecCommand()
	command.RequestWindowUnix = time.Now().Add(-time.Hour).Unix()
	command.IssuedAt = time.Unix(command.RequestWindowUnix, 0).UTC()
	command.ExpiresAt = command.IssuedAt.Add(5 * time.Minute)
	completion := nodeExecReceipt(command, nodeExecResult(command))
	hash, _ := command.SHA256()
	batch := guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("a", 32), OwnerOperationID: command.StartOperationID, NodeID: command.NodeID, NodeGenerationSHA256: command.NodeGenerationSHA256, Sequence: 1, RejectThroughUnix: time.Now().Add(-30 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{{ExecID: command.ExecID, CommandSHA256: hash, StartOperationID: command.StartOperationID, RequestWindowUnix: command.RequestWindowUnix, ExpiresAt: command.ExpiresAt, ResultSHA256: completion.ResultSHA256, Status: "completed"}}}
	return machines.ExecRetirement{Completions: []machines.ExecCompletion{completion}, Command: batch}
}

func sec90Marker(*Client) revocationMarker {
	return revocationMarker{Version: 1, NodeID: strings.Repeat("1", 32), CertificateSHA256: strings.Repeat("2", 64), Path: "/v1/nodes/heartbeat", ObservedAt: time.Unix(1700000000, 0).UTC()}
}

// sec90StateOp is one state-root operation: name is the record it writes,
// reads or removes in the state directory.
type sec90StateOp struct {
	name   string
	record string
	writes bool
	// removes is set for the operations that end with the record removed.
	removes bool
	// setup plants what the operation needs (it may also publish the
	// record) and returns the operation, repeatable.
	setup func(t *testing.T, c *Client) func() error
	// once, when set, is the operation alone for a single call (the
	// removal without the save that makes it repeatable).
	once func(t *testing.T, c *Client) func() error
}

func sec90StateOps() []sec90StateOp {
	return []sec90StateOp{
		{name: "identity-save", record: "identity.json", writes: true, setup: func(t *testing.T, c *Client) func() error {
			return func() error { c.state.Sequence++; return c.save() }
		}},
		{name: "identity-read", record: "identity.json", setup: func(t *testing.T, c *Client) func() error {
			return func() error {
				raw, err := readStateSecret(c.cfg.StateDirectory, "identity.json")
				if err == nil && !strings.Contains(string(raw), `"key_pem"`) {
					return fmt.Errorf("identity read %q", raw)
				}
				return err
			}
		}},
		{name: "revocation-write", record: revocationFile, writes: true, setup: func(t *testing.T, c *Client) func() error {
			return func() error {
				m := sec90Marker(c)
				m.ObservedAt = m.ObservedAt.Add(time.Second)
				m.NodeID = fmt.Sprintf("%032x", time.Now().UnixNano())
				return writeRevocationMarker(c.cfg.StateDirectory, m)
			}
		}},
		{name: "revocation-read", record: revocationFile, setup: func(t *testing.T, c *Client) func() error {
			if err := writeRevocationMarker(c.cfg.StateDirectory, sec90Marker(c)); err != nil {
				t.Fatal(err)
			}
			return func() error {
				m, err := readRevocationMarker(c.cfg.StateDirectory)
				if err == nil && (m == nil || m.NodeID != sec90Marker(c).NodeID) {
					return fmt.Errorf("revocation marker read %+v", m)
				}
				return err
			}
		}},
		{name: "security-floor-raise", record: SecurityFloorFile, writes: true, setup: func(t *testing.T, c *Client) func() error {
			epoch := 0
			return func() error {
				// The floor never lowers; a long race stops raising at the
				// largest epoch.
				epoch = min(epoch+1, securityepoch.MaxEpoch)
				s, err := observeSecurityFloor(c.cfg.StateDirectory, epoch)
				if err == nil && s.Floor != epoch {
					return fmt.Errorf("security floor raise %+v", s)
				}
				return err
			}
		}},
		{name: "security-floor-read", record: SecurityFloorFile, setup: func(t *testing.T, c *Client) func() error {
			if _, err := observeSecurityFloor(c.cfg.StateDirectory, 7); err != nil {
				t.Fatal(err)
			}
			return func() error {
				s, err := observeSecurityFloor(c.cfg.StateDirectory, 7)
				if err == nil && (s.Unreadable || s.Raised || s.Floor != 7) {
					return fmt.Errorf("security floor read %+v", s)
				}
				return err
			}
		}},
		{name: "security-floor-upgrade-window", record: ServiceUpgradePendingFile, setup: func(t *testing.T, c *Client) func() error {
			if err := os.WriteFile(filepath.Join(c.cfg.StateDirectory, ServiceUpgradePendingFile), []byte(`{"outcome":"pending"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() error {
				s, err := observeSecurityFloor(c.cfg.StateDirectory, 9)
				if err == nil && (!s.Deferred || s.Raised) {
					return fmt.Errorf("security floor raise not deferred %+v", s)
				}
				return err
			}
		}},
		{name: "certificate-recovery-save", record: certificateRecoveryFile, writes: true, setup: func(t *testing.T, c *Client) func() error {
			n := 0
			return func() error {
				n++
				return c.saveCertificateRecovery(certificateRecoveryPending{Version: 1, PendingRotationSHA256: fmt.Sprintf("%064x", n)})
			}
		}},
		{name: "certificate-recovery-read", record: certificateRecoveryFile, setup: func(t *testing.T, c *Client) func() error {
			if err := c.saveCertificateRecovery(certificateRecoveryPending{Version: 1, PendingRotationSHA256: strings.Repeat("e", 64)}); err != nil {
				t.Fatal(err)
			}
			return func() error {
				raw, err := readStateSecret(c.cfg.StateDirectory, certificateRecoveryFile)
				if err == nil && !strings.Contains(string(raw), strings.Repeat("e", 64)) {
					return fmt.Errorf("recovery read %q", raw)
				}
				return err
			}
		}},
		{name: "exec-retention-advance", record: execRetentionFile, writes: true, setup: func(t *testing.T, c *Client) func() error {
			floor := time.Now().Add(-time.Hour).Unix()
			return func() error {
				floor++
				got, err := c.advanceExecFloor(time.Now(), floor)
				if err == nil && got < floor {
					return fmt.Errorf("exec floor %d < %d", got, floor)
				}
				return err
			}
		}},
		{name: "exec-retention-read", record: execRetentionFile, setup: func(t *testing.T, c *Client) func() error {
			want, err := c.advanceExecFloor(time.Now(), time.Now().Add(-time.Hour).Unix())
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				got, err := c.execRejectionFloor()
				if err == nil && got != want {
					return fmt.Errorf("exec floor %d, want %d", got, want)
				}
				return err
			}
		}},
		{name: "exec-retirement-save", record: execRetirementFile, writes: true, setup: func(t *testing.T, c *Client) func() error {
			r := sec90ExecRetirement(c)
			return func() error { return c.saveExecRetirement(r) }
		}},
		{name: "exec-retirement-read", record: execRetirementFile, setup: func(t *testing.T, c *Client) func() error {
			if err := c.saveExecRetirement(sec90ExecRetirement(c)); err != nil {
				t.Fatal(err)
			}
			return func() error {
				raw, err := readStateExecRecord(c.cfg.StateDirectory, execRetirementFile)
				var r machines.ExecRetirement
				if err == nil && (json.Unmarshal(raw, &r) != nil || r.Validate() != nil) {
					return fmt.Errorf("exec retirement read %q", raw)
				}
				return err
			}
		}},
		{name: "exec-retirement-remove", record: execRetirementFile, writes: true, removes: true, setup: func(t *testing.T, c *Client) func() error {
			r := sec90ExecRetirement(c)
			return func() error {
				if err := c.saveExecRetirement(r); err != nil {
					return err
				}
				return removeStateRecord(c.cfg.StateDirectory, execRetirementFile)
			}
		}, once: func(t *testing.T, c *Client) func() error {
			if err := c.saveExecRetirement(sec90ExecRetirement(c)); err != nil {
				t.Fatal(err)
			}
			return func() error { return removeStateRecord(c.cfg.StateDirectory, execRetirementFile) }
		}},
	}
}

func sec90StateReaders(writes bool) []hostpathtest.Reader {
	var out []hostpathtest.Reader
	for _, op := range sec90StateOps() {
		if op.writes != writes {
			continue
		}
		op := op
		out = append(out, hostpathtest.Reader{Name: op.name, Build: func(t *testing.T) hostpathtest.Record {
			c := sec65Client(t)
			run := op.setup(t, c)
			if op.writes {
				if err := run(); err != nil {
					t.Fatal(err)
				}
				if op.removes {
					// The race needs the record present between calls.
					r := sec90ExecRetirement(c)
					if err := c.saveExecRetirement(r); err != nil {
						t.Fatal(err)
					}
				}
			}
			return hostpathtest.Record{Root: c.cfg.StateDirectory, Target: filepath.Join(c.cfg.StateDirectory, op.record), Refused: sec90StateRefused, Writes: op.writes, Read: run}
		}})
	}
	return out
}

// No state-root operation is a known loser: each pins the state directory
// once and acts below it.
func TestSEC90AncestorAndRootRacesAgainstStateRecordWriters(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90StateReaders(true), nil)
}

func TestSEC90AncestorAndRootRacesAgainstStateRecordReaders(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec90StateReaders(false), nil)
}

// sec90OnStatePin installs stateRootOpenedHook for one operation: the first
// pin of the client's state directory moves it away (to state+"-opened")
// and, with replace, puts a copy of its regular files at its path. It
// returns the moved path.
func sec90OnStatePin(t *testing.T, state string, replace bool) string {
	t.Helper()
	moved := state + "-opened"
	var once sync.Once
	stateRootOpenedHook = func(root *os.File) {
		if root.Name() != state {
			return
		}
		once.Do(func() {
			if err := os.Rename(state, moved); err != nil {
				t.Error(err)
				return
			}
			if !replace {
				return
			}
			if err := os.Mkdir(state, 0o700); err != nil {
				t.Error(err)
				return
			}
			entries, err := os.ReadDir(moved)
			if err != nil {
				t.Error(err)
				return
			}
			for _, e := range entries {
				if !e.Type().IsRegular() {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(moved, e.Name()))
				if err == nil {
					err = os.WriteFile(filepath.Join(state, e.Name()), raw, 0o600)
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	t.Cleanup(func() { stateRootOpenedHook = nil })
	return moved
}

func sec90FileBytes(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// SEC-90 slice 3: every state-root operation acts below the state directory
// it pinned. The pinned directory is moved away inside the call and a copy
// of its files takes its path ("replaced") or nothing does ("missing"). A
// writer must change the record in the pinned directory only and leave the
// copy as it was; a reader must succeed from the pinned directory (the
// copy's record is replaced with garbage, so a read by path refuses or
// differs). No temporary file may be left in either.
func TestSEC90StateRecordsActBelowPinnedState(t *testing.T) {
	for _, op := range sec90StateOps() {
		for _, phase := range []string{"replaced", "missing"} {
			t.Run(op.name+"/"+phase, func(t *testing.T) {
				c := sec65Client(t)
				run := op.setup(t, c)
				if op.once != nil {
					run = op.once(t, c)
				}
				state := c.cfg.StateDirectory
				before := sec90FileBytes(t, filepath.Join(state, op.record))
				moved := sec90OnStatePin(t, state, phase == "replaced")
				if phase == "replaced" && !op.writes {
					// The copy's record is not a record: a read by path refuses.
					stateRootOpenedHook = sec90AfterPin(stateRootOpenedHook, func() {
						if err := os.WriteFile(filepath.Join(state, op.record), []byte("not a record"), 0o600); err != nil {
							t.Error(err)
						}
					})
				}
				if err := run(); err != nil {
					t.Fatalf("operation: %v", err)
				}
				stateRootOpenedHook = nil
				after := sec90FileBytes(t, filepath.Join(moved, op.record))
				switch {
				case op.removes:
					if after != "" {
						t.Error("the pinned directory's record was not removed")
					}
					if phase == "replaced" && sec90FileBytes(t, filepath.Join(state, op.record)) == "" {
						t.Error("the record at the state path was removed")
					}
				case op.writes:
					if after == "" || after == before {
						t.Errorf("the pinned directory's record was not written (%q)", after)
					}
					if phase == "replaced" && sec90FileBytes(t, filepath.Join(state, op.record)) != before {
						t.Error("the record at the state path changed")
					}
				default:
					if after != before {
						t.Error("a reader changed the pinned directory's record")
					}
				}
				for _, d := range []string{moved, state} {
					entries, err := os.ReadDir(d)
					if os.IsNotExist(err) {
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					for _, e := range entries {
						if strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".pending") {
							t.Errorf("%s holds a temporary file %s", d, e.Name())
						}
					}
				}
			})
		}
	}
}

// sec90AfterPin runs hook, then after.
func sec90AfterPin(hook func(*os.File), after func()) func(*os.File) {
	var once sync.Once
	return func(root *os.File) {
		hook(root)
		once.Do(after)
	}
}

// SEC-90 slice 3: openClient opens the lock, reads the identity and the
// revocation marker, and saves a new identity below the state directory it
// pinned. The directory is moved away right after the pin: the new client's
// lock and identity are in the pinned directory, and nothing is created at
// the state path.
func TestSEC90OpenClientActsBelowPinnedState(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			open, _ := commandClientFixture(t, httpHandlerFunc(t, nil))
			c := open()
			cfg := c.cfg
			c.Close()
			state := cfg.StateDirectory
			if err := os.RemoveAll(state); err != nil {
				t.Fatal(err)
			}
			moved := sec90OnStatePin(t, state, phase == "replaced")
			client, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for _, name := range []string{"lock", "identity.json"} {
				if _, err := os.Lstat(filepath.Join(moved, name)); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if _, err := os.Lstat(filepath.Join(state, name)); !os.IsNotExist(err) {
					t.Errorf("%s was created at the state path: %v", name, err)
				}
			}
		})
	}
}

// SEC-90 slice 3: archiveCompletedRecovery reads the receipt, links it to
// its archive and removes it below the state directory it pinned. The
// directory is moved away after the pin: the archive is linked and the
// receipt removed in the pinned directory, and the copy at the path keeps
// its receipt and gains no archive.
func TestSEC90CertificateRecoveryArchiveActsBelowPinnedState(t *testing.T) {
	for _, phase := range []string{"replaced", "missing"} {
		t.Run(phase, func(t *testing.T) {
			c := sec90CompletedRecovery(t)
			state := c.cfg.StateDirectory
			moved := sec90OnStatePin(t, state, phase == "replaced")
			if err := c.archiveCompletedRecovery(); err != nil {
				t.Fatal(err)
			}
			stateRootOpenedHook = nil
			if sec90FileBytes(t, filepath.Join(moved, certificateRecoveryFile)) != "" {
				t.Error("the pinned directory's receipt was not removed")
			}
			if files, _ := filepath.Glob(filepath.Join(moved, "certificate-recovery-*.json")); len(files) != 1 {
				t.Errorf("pinned directory archives %v", files)
			}
			if phase == "replaced" {
				if sec90FileBytes(t, filepath.Join(state, certificateRecoveryFile)) == "" {
					t.Error("the receipt at the state path was removed")
				}
				if files, _ := filepath.Glob(filepath.Join(state, "certificate-recovery-*.json")); len(files) != 0 {
					t.Errorf("archived at the state path: %v", files)
				}
			}
		})
	}
}

// sec90CompletedRecovery is a client whose certificate recovery completed
// and whose identity has since rotated: archiveCompletedRecovery archives
// its receipt.
func sec90CompletedRecovery(t *testing.T) *Client {
	t.Helper()
	_, c, ca, signer := certificateRecoveryFixture(t, func(http.ResponseWriter, *http.Request, []byte, []byte) { t.Error("unexpected network") })
	t.Cleanup(c.Close)
	if _, err := c.PrepareCertificateRecovery(context.Background()); err != nil {
		t.Fatal(err)
	}
	p, err := c.readCertificateRecovery()
	if err != nil {
		t.Fatal(err)
	}
	p.Replacement = &issuedIdentity{NodeID: c.state.NodeID, CertificatePEM: string(recoveryTestLeaf(t, ca, signer, p.CSRPEM, c.state.NodeID, false)), CAPEM: string(ca)}
	if err = c.saveCertificateRecovery(p); err != nil {
		t.Fatal(err)
	}
	// A later ordinary rotation whose certificate has since expired, as in
	// TestCertificateRecoveryArchivesCompletedAfterRotationAndProgress.
	key, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	c.state.KeyPEM, c.state.CSRPEM = key, csr
	c.state.CertificatePEM = recoveryTestLeaf(t, ca, signer, csr, c.state.NodeID, true)
	if err = c.save(); err != nil {
		t.Fatal(err)
	}
	return c
}

// SEC-90 slice 3: every state-root operation closes the state directory and
// record descriptors it opens. The garbage collector is off while
// descriptors are counted, so an *os.File left to its finalizer counts as a
// leak.
func TestSEC90StateRecordsCloseDescriptors(t *testing.T) {
	open := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	for _, op := range sec90StateOps() {
		t.Run(op.name, func(t *testing.T) {
			c := sec65Client(t)
			run := op.setup(t, c)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			gc := debug.SetGCPercent(-1)
			before := open()
			for range 20 {
				if err := run(); err != nil {
					t.Fatal(err)
				}
			}
			after := open()
			debug.SetGCPercent(gc)
			if after > before {
				t.Errorf("%d descriptors open before 20 calls, %d after", before, after)
			}
		})
	}
	t.Run("archive", func(t *testing.T) {
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		for range 3 {
			c := sec90CompletedRecovery(t)
			before := open()
			if err := c.archiveCompletedRecovery(); err != nil {
				t.Fatal(err)
			}
			if after := open(); after > before {
				t.Errorf("archive: %d descriptors before, %d after", before, after)
			}
		}
	})
	t.Run("open-client", func(t *testing.T) {
		c := sec65Client(t)
		cfg := c.cfg
		c.Close()
		gc := debug.SetGCPercent(-1)
		defer debug.SetGCPercent(gc)
		before := open()
		for range 10 {
			client, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			client.Close()
		}
		if after := open(); after > before {
			t.Errorf("Open: %d descriptors before, %d after", before, after)
		}
	})
}

// SEC-90 slice 3: the state-root writers keep their barriers, in order,
// through syncJournal: the new record's inode is fsynced before its name
// points at it, and the state directory is fsynced last, once the record's
// name holds the new inode (or, after a removal, nothing).
func TestSEC90StateRecordBarriers(t *testing.T) {
	for _, op := range sec90StateOps() {
		if !op.writes {
			continue
		}
		t.Run(op.name, func(t *testing.T) {
			c := sec65Client(t)
			run := op.setup(t, c)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			state := c.cfg.StateDirectory
			if op.removes {
				if err := c.saveExecRetirement(sec90ExecRetirement(c)); err != nil {
					t.Fatal(err)
				}
				run = func() error { return removeStateRecord(state, op.record) }
			}
			fx := hostpathtest.Record{Root: state, Target: filepath.Join(state, op.record)}
			before := sec90Ino(t, fx.Target)
			barriers := sec90StateBarriers(t, fx, run)
			after := sec90Ino(t, fx.Target)
			if len(barriers) == 0 {
				t.Fatal("no barrier")
			}
			last := barriers[len(barriers)-1]
			if last.what != "state" {
				t.Errorf("the last barrier is not the state directory: %+v", barriers)
			}
			if op.removes {
				if after != 0 || last.recordAt != 0 {
					t.Errorf("the state directory was fsynced before the removal: %+v", barriers)
				}
				return
			}
			if after == 0 || after == before || last.recordAt != after {
				t.Errorf("the state directory was fsynced before the record was published (%d, then %d): %+v", before, after, barriers)
			}
			if !sec90HasFileBarrier(barriers, after, before) {
				t.Errorf("the new record was not fsynced before it was published: %+v", barriers)
			}
		})
	}
	t.Run("archive", func(t *testing.T) {
		c := sec90CompletedRecovery(t)
		state := c.cfg.StateDirectory
		fx := hostpathtest.Record{Root: state, Target: filepath.Join(state, certificateRecoveryFile)}
		barriers := sec90StateBarriers(t, fx, c.archiveCompletedRecovery)
		// The archive link is made durable before the receipt is removed,
		// and the removal is made durable last.
		if len(barriers) < 2 || barriers[len(barriers)-2].what != "state" || barriers[len(barriers)-2].recordAt == 0 || barriers[len(barriers)-1].what != "state" || barriers[len(barriers)-1].recordAt != 0 {
			t.Errorf("archive barriers %+v", barriers)
		}
	})
}

// sec90StateBarriers is sec90Barriers for a record directly in the state
// directory (the journal is the state directory itself).
func sec90StateBarriers(t *testing.T, fx hostpathtest.Record, write func() error) []sec90Barrier {
	t.Helper()
	out := sec90Barriers(t, fx, write)
	for i := range out {
		if out[i].what == "journal" {
			out[i].what = "state"
		}
	}
	return out
}

// SEC-90 slice 3: a state directory exchanged with a relative symlink that
// stays beneath its parent (RESOLVE_BENEATH alone would not refuse it) is
// never followed by a state-root writer.
func TestSEC90StateWritersRefuseSymlinkedState(t *testing.T) {
	c := sec65Client(t)
	state := c.cfg.StateDirectory
	other := state + "-other"
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	alt := filepath.Join(filepath.Dir(state), "alt")
	if err := os.Symlink(filepath.Base(other), alt); err != nil {
		t.Fatal(err)
	}
	if bad := hostpathtest.ExchangeLoop(t, state, alt, 2*time.Second, func() string {
		if err := c.save(); err != nil && !sec90StateRefused(err) {
			return "untyped refusal: " + err.Error()
		}
		if _, err := observeSecurityFloor(state, 3); err != nil && !sec90StateRefused(err) {
			return "untyped refusal: " + err.Error()
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			return "published through a symlinked state directory"
		}
		return ""
	}); bad != "" {
		t.Fatal(bad)
	}
}
