package checkpoint

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// M5-05 deterministic process-death matrix. A child test process performs one
// durable checkpoint step and SIGKILLs itself at a named boundary (no deferred
// cleanup runs). The parent then reopens the store and checks the invariants:
// a durable record is either the exact previous or the exact next revision,
// replay converges, a committed claim never authorizes a second launch or a
// second successor, payload/memory files are never collected before retirement
// and a durable collection intent, and a sibling generation is never mixed in.
//
// This models abrupt process death on a live kernel. It does not model power
// loss (unsynced page-cache loss); that remains a lab/hardware boundary.

const faultChildEnv = "CHECKPOINT_FAULT_CHILD"

type faultChildSpec struct {
	Root     string   `json:"root"`
	Manifest Manifest `json:"manifest"`
	Step     string   `json:"step"`
	Boundary string   `json:"boundary"`
}

func faultSources() Sources {
	b := bytes.Repeat([]byte("x"), 4096)
	return Sources{bytes.NewReader(b), bytes.NewReader(b), io.LimitReader(zeros{}, 128<<20), bytes.NewReader(b)}
}
func faultRuntime(m Manifest) RuntimeIdentity {
	r := resumeIdentity(m)
	return RuntimeIdentity{OperationID: r.OperationID, CommandSHA256: r.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 101, StartTicks: 124, CgroupDevice: 1, CgroupInode: 43}
}
func faultResumeExit(m Manifest) ExitProof {
	return ExitProof{Runtime: faultRuntime(m), ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: sourceProof(m).ExitedAt.Add(time.Second)}
}

var faultSteps = []string{"publish", "source-exit", "claim", "running", "resume-exit", "retire", "collect"}

func faultStep(ctx context.Context, s *Store, m Manifest, step string) error {
	id, pin := m.CheckpointID, m.SHA256()
	var e error
	switch step {
	case "collect-relinquished":
		o, err := s.Ownership(ctx, id, pin)
		if err != nil {
			return err
		}
		_, e = s.CollectRelinquished(ctx, id, releaseAuthority(o))
	case "relinquish":
		_, e = s.Relinquish(ctx, relinquishRequest(m))
	case "begin-export":
		e = s.BeginExportHold(ctx, fixtureExportHold(m))
	case "release-export":
		e = s.ReleaseExportHold(ctx, fixtureExportHold(m))
	case "publish":
		_, e = s.Publish(ctx, m, faultSources())
	case "source-exit":
		_, e = s.RecordSourceExit(ctx, id, pin, sourceProof(m))
	case "claim":
		var fresh bool
		_, fresh, e = s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility)
		if e == nil && !fresh {
			e = errors.New("fixture claim was not fresh")
		}
	case "running":
		_, e = s.RecordResumeRunning(ctx, id, pin, resumeIdentity(m), faultRuntime(m))
	case "resume-exit":
		_, e = s.RecordResumeExit(ctx, id, pin, resumeIdentity(m), faultResumeExit(m))
	case "retire":
		_, e = s.Retire(ctx, id, pin)
	case "collect":
		_, e = s.Collect(ctx, id, pin)
	case "unlaunched-retire", "retry-claim", "retry-running", "retry-exit", "retry-retire":
		in := &dfInputs{m: m}
		if step != "unlaunched-retire" {
			prior, err := s.Ownership(ctx, id, pin)
			if err != nil || len(prior.RetiredAttempts) != 1 {
				return fmt.Errorf("missing predecessor retirement: %v", err)
			}
			in.bindTransition(prior)
		}
		_, e = dfStep(ctx, s, in, step)
	default:
		e = fmt.Errorf("unknown step %q", step)
	}
	return e
}

// TestCheckpointFaultChild is the crashing half of the matrix; it is inert
// unless the parent supplies its specification.
func TestCheckpointFaultChild(t *testing.T) {
	raw := os.Getenv(faultChildEnv)
	if raw == "" {
		t.Skip("child process only")
	}
	var spec faultChildSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatal(err)
	}
	s, err := Open(spec.Root, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	faultBoundary = func(name string) {
		if name == spec.Boundary {
			fmt.Println("boundary-reached")
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
			time.Sleep(time.Minute)
		}
	}
	err = faultStep(context.Background(), s, spec.Manifest, spec.Step)
	t.Fatalf("boundary %q not reached: %v", spec.Boundary, err)
}

func runFaultChild(t *testing.T, spec faultChildSpec) {
	t.Helper()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCheckpointFaultChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), faultChildEnv+"="+string(raw))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reached := false
	scanner := bufio.NewScanner(stdout)
	var out []string
	for scanner.Scan() {
		out = append(out, scanner.Text())
		if scanner.Text() == "boundary-reached" {
			reached = true
		}
	}
	err = cmd.Wait()
	status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !reached || err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("child did not die at %s/%s: %v %v", spec.Step, spec.Boundary, err, out)
	}
}

func faultTemps(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var temps []string
	for _, e := range entries {
		if orphanTemp.MatchString(e.Name()) {
			temps = append(temps, e.Name())
		}
	}
	return temps
}
func ownershipBytes(t *testing.T, root string, m Manifest) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, m.CheckpointID+".ownership.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func memoryPresent(root string, m Manifest) bool {
	_, err := os.Lstat(filepath.Join(root, m.CheckpointID, MemoryFileName))
	return err == nil
}

// expected phase before and after each ownership step
var faultPhases = map[string][2]string{
	"source-exit": {"", "source_exited"},
	"claim":       {"source_exited", "resume_claimed"},
	"running":     {"resume_claimed", "resume_running"},
	"resume-exit": {"resume_running", "resume_exited"},
	"retire":      {"resume_exited", "retired"},
}

func TestCheckpointProcessDeathAtEveryDurableBoundary(t *testing.T) {
	if os.Getenv(faultChildEnv) != "" {
		t.Skip("parent only")
	}
	type tc struct{ step, boundary string }
	var cases []tc
	sample := fixtureManifest()
	for _, b := range []string{"publish-artifacts-synced", "publish-manifest-synced", "publish-stage-synced", "metadata-temp-synced:" + sample.CheckpointID + ".provenance.json", "metadata-linked:" + sample.CheckpointID + ".provenance.json", "metadata-temp-unlinked:" + sample.CheckpointID + ".provenance.json", "publish-provenance-durable", "publish-renamed"} {
		cases = append(cases, tc{"publish", b})
	}
	for _, step := range []string{"source-exit", "claim", "running", "resume-exit", "retire"} {
		cases = append(cases, tc{step, "owner-temp-synced"}, tc{step, "owner-renamed"})
	}
	for _, name := range []string{".collection-intent.json", ".collected.json"} {
		for _, b := range []string{"metadata-temp-synced:", "metadata-linked:", "metadata-temp-unlinked:"} {
			cases = append(cases, tc{"collect", b + sample.CheckpointID + name})
		}
	}
	for _, c := range cases {
		t.Run(c.step+"/"+c.boundary, func(t *testing.T) {
			ctx := context.Background()
			s, root, m, _ := storeFixture(t)
			id, pin := m.CheckpointID, m.SHA256()
			// An adjacent generation of the same machine shares the store root.
			sibling := m
			sibling.CheckpointID = strings.Repeat("9", 32)
			sibling.Source.Generation = m.Source.Generation + 1
			siblingPin := sibling.SHA256()
			if _, e := s.Publish(ctx, sibling, faultSources()); e != nil {
				t.Fatal(e)
			}
			if _, e := s.RecordSourceExit(ctx, sibling.CheckpointID, siblingPin, sourceProof(sibling)); e != nil {
				t.Fatal(e)
			}
			siblingOwner := ownershipBytes(t, root, sibling)
			for _, prior := range faultSteps {
				if prior == c.step {
					break
				}
				if e := faultStep(ctx, s, m, prior); e != nil {
					t.Fatal(prior, e)
				}
			}
			before := ownershipBytes(t, root, m)
			if c.step == "collect" && !memoryPresent(root, m) {
				t.Fatal("fixture collected early")
			}

			runFaultChild(t, faultChildSpec{Root: root, Manifest: m, Step: c.step, Boundary: c.boundary})

			s2, err := Open(root, testOwner())
			if err != nil {
				t.Fatal(err)
			}
			defer s2.Close()
			// No generation mixing: the sibling is unaffected, and each pin binds
			// exactly one directory.
			if got, e := s2.Verify(ctx, sibling.CheckpointID, siblingPin); e != nil || got != sibling.Canonical() {
				t.Fatal("sibling generation damaged", e)
			}
			if _, e := s2.Verify(ctx, sibling.CheckpointID, pin); e == nil {
				t.Fatal("foreign generation pin verified sibling")
			}
			if _, e := s2.Verify(ctx, id, siblingPin); e == nil {
				t.Fatal("sibling pin verified crashed generation")
			}
			if !bytes.Equal(ownershipBytes(t, root, sibling), siblingOwner) {
				t.Fatal("sibling ownership changed")
			}
			// Orphan temporaries are swept under the store lock on reopen.
			if temps := faultTemps(t, root); len(temps) != 0 {
				t.Fatal("orphan temporaries survived reopen", temps)
			}
			for _, suffix := range []string{".provenance.json", ".collection-intent.json", ".collected.json"} {
				var st unix.Stat_t
				if e := unix.Lstat(filepath.Join(root, id+suffix), &st); e == nil && st.Nlink != 1 {
					t.Fatal("metadata link count not restored", suffix, st.Nlink)
				}
			}

			switch c.step {
			case "publish":
				committed := c.boundary == "publish-renamed"
				got, e := s2.Verify(ctx, id, pin)
				if committed != (e == nil) {
					t.Fatalf("publication visibility committed=%v err=%v", committed, e)
				}
				if committed {
					if got != m.Canonical() {
						t.Fatal("published manifest mixed")
					}
					denied := forbiddenReader{t}
					if r, e := s2.Publish(ctx, m, Sources{denied, denied, denied, denied}); e != nil || r != m.Canonical() {
						t.Fatal("committed replay", e)
					}
					break
				}
				// An unpublished stage is never adopted, claimed or collected.
				denied := forbiddenReader{t}
				if _, e := s2.Publish(ctx, m, Sources{denied, denied, denied, denied}); !errors.Is(e, ErrRecoveryRequired) {
					t.Fatal("unpublished stage adopted", e)
				}
				if _, e := s2.RecordSourceExit(ctx, id, pin, sourceProof(m)); e == nil {
					t.Fatal("unpublished checkpoint gained ownership")
				}
				if _, e := s2.Collect(ctx, id, pin); e == nil {
					t.Fatal("unpublished checkpoint collected")
				}
				if ownershipBytes(t, root, m) != nil {
					t.Fatal("unpublished checkpoint has ownership")
				}
				// The sibling remains claimable for exactly one successor.
				if _, fresh, e := s2.ClaimResume(ctx, sibling.CheckpointID, siblingPin, resumeIdentity(sibling), sibling.Compatibility); e != nil || !fresh {
					t.Fatal("sibling claim", e)
				}
			case "collect":
				// Payload deletion starts only after the intent write returns, so
				// every intent boundary leaves memory in place; every receipt
				// boundary follows deletion, so memory is already gone there.
				intentBoundary := strings.HasSuffix(c.boundary, id+".collection-intent.json")
				if memoryPresent(root, m) != intentBoundary {
					t.Fatal("memory presence does not match the durable collection state", c.boundary)
				}
				if _, _, e := s2.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); e == nil {
					t.Fatal("collecting checkpoint claimed")
				}
				r, e := s2.Collect(ctx, id, pin)
				if e != nil || !r.Valid() {
					t.Fatal("collection did not converge", e)
				}
				replay, e := s2.Collect(ctx, id, pin)
				if e != nil || replay.CollectedAt != r.CollectedAt {
					t.Fatal("receipt changed", e)
				}
				if memoryPresent(root, m) {
					t.Fatal("memory retained after receipt")
				}
				if r.Ownership.Phase != "retired" || !bytes.Equal(ownershipBytes(t, root, m), before) {
					t.Fatal("collection changed ownership")
				}
			default:
				phases := faultPhases[c.step]
				committed := c.boundary == "owner-renamed"
				o, e := s2.Ownership(ctx, id, pin)
				if e != nil {
					t.Fatal("ownership unreadable after crash", e)
				}
				want := phases[0]
				if want == "" {
					want = "committed"
				}
				if committed {
					want = phases[1]
				} else if !bytes.Equal(ownershipBytes(t, root, m), before) {
					t.Fatal("uncommitted record changed")
				}
				if o.Phase != want {
					t.Fatalf("phase %q want %q", o.Phase, want)
				}
				// Payload and memory stay pinned until retirement and collection.
				if _, e := s2.Verify(ctx, id, pin); e != nil || !memoryPresent(root, m) {
					t.Fatal("payload changed before collection", e)
				}
				if o.Phase != "retired" {
					if _, e := s2.Collect(ctx, id, pin); !errors.Is(e, ErrBusy) {
						t.Fatal("premature collection", e)
					}
				}
				if c.step == "claim" {
					// A committed claim is lookup only; an uncommitted one was never
					// returned, so exactly one fresh launch authority exists overall.
					_, fresh, e := s2.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility)
					if e != nil || fresh == committed {
						t.Fatalf("claim replay fresh=%v committed=%v err=%v", fresh, committed, e)
					}
					if _, again, e := s2.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); e != nil || again {
						t.Fatal("second launch authority", e)
					}
					other := resumeIdentity(m)
					other.OperationID = strings.Repeat("3", 32)
					if _, _, e := s2.ClaimResume(ctx, id, pin, other, m.Compatibility); e == nil {
						t.Fatal("second successor after crash")
					}
				} else if e := faultStep(ctx, s2, m, c.step); e != nil {
					t.Fatal("replay did not converge", e)
				}
				o, e = s2.Ownership(ctx, id, pin)
				if e != nil || o.Phase != phases[1] {
					t.Fatal("converged phase", o.Phase, e)
				}
				if c.step == "running" {
					other := faultRuntime(m)
					other.StartTicks++
					if _, e := s2.RecordResumeRunning(ctx, id, pin, resumeIdentity(m), other); e == nil {
						t.Fatal("second runtime owner recorded")
					}
				}
			}
		})
	}
}

// Before the sweep, a writer killed between linking a metadata record and
// unlinking its temporary left the record with two links. Every reader requires
// one link, so the checkpoint was stuck in ErrRecoveryRequired forever and its
// memory file could never be collected. Owner temporaries likewise survived and
// failed the node's exact checkpoint-artifacts inventory during network drain.
func TestOrphanTemporarySweepIsBoundedToStoreTemporaries(t *testing.T) {
	ctx := context.Background()
	s, root, m, src := storeFixture(t)
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	keep := []string{".checkpoint-owner-short", ".unrelated", ".checkpoint-stage-" + strings.Repeat("0", 32)}
	for _, name := range keep[:2] {
		if e := os.WriteFile(filepath.Join(root, name), []byte("x"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Mkdir(filepath.Join(root, keep[2]), 0700); e != nil {
		t.Fatal(e)
	}
	orphan := ".checkpoint-collection-" + strings.Repeat("a", 32)
	if e := os.Link(filepath.Join(root, m.CheckpointID+".provenance.json"), filepath.Join(root, orphan)); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); e != nil {
		t.Fatal(e)
	}
	if found, e := s.ReadPublicationMetadata(ctx, m.CheckpointID, m.SHA256()); e != nil || !found {
		t.Fatal("provenance unreadable after sweep", e)
	}
	for _, name := range keep {
		if _, e := os.Lstat(filepath.Join(root, name)); e != nil {
			t.Fatal("swept unrelated entry", name)
		}
	}
	if _, e := os.Lstat(filepath.Join(root, orphan)); !os.IsNotExist(e) {
		t.Fatal("orphan retained")
	}
	// A temp-shaped directory or symlink is not a store temporary: fail closed.
	for i, make := range []func(string) error{func(p string) error { return os.Mkdir(p, 0700) }, func(p string) error { return os.Symlink("/etc/passwd", p) }} {
		name := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat(fmt.Sprint(i), 32))
		if e := make(name); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("unexpected temp-shaped object accepted", e)
		}
		if _, e := os.Lstat(name); e != nil {
			t.Fatal("unexpected object removed")
		}
		os.Remove(name)
	}
}

// A temp-shaped name is only swept when it is exactly what a dead writer can
// leave: an unlinked owner temporary has one link, and a metadata temporary has
// at most a second link that is a metadata record in this store directory.
// Hard links to anything else (a file outside the store, a checkpoint payload
// file, an owner temporary that was linked) and group/other-accessible files
// fail closed without being unlinked.
func TestOrphanTemporarySweepRefusesForeignHardLinks(t *testing.T) {
	ctx := context.Background()
	s, root, m, src := storeFixture(t)
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	outsideDir, err := os.MkdirTemp(filepath.Dir(root), ".checkpoint-outside-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(outsideDir) })
	outside := filepath.Join(outsideDir, "foreign")
	if err = os.WriteFile(outside, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	provenance := filepath.Join(root, m.CheckpointID+".provenance.json")
	memory := filepath.Join(root, m.CheckpointID, MemoryFileName)
	ownerTemp := filepath.Join(root, ".checkpoint-owner-"+strings.Repeat("b", 32))
	collectionTemp := filepath.Join(root, ".checkpoint-collection-"+strings.Repeat("c", 32))
	cases := []struct {
		name   string
		target string
		create func(string) error
	}{
		{"owner temporary linked to a record", ownerTemp, func(p string) error { return os.Link(provenance, p) }},
		{"metadata temporary linked outside the store", collectionTemp, func(p string) error { return os.Link(outside, p) }},
		{"metadata temporary linked to payload memory", collectionTemp, func(p string) error { return os.Link(memory, p) }},
		{"group-readable metadata temporary", collectionTemp, func(p string) error {
			if e := os.WriteFile(p, []byte("x"), 0600); e != nil {
				return e
			}
			return os.Chmod(p, 0640)
		}},
	}
	for _, c := range cases {
		if e := c.create(c.target); e != nil {
			t.Fatal(c.name, e)
		}
		if _, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(c.name, "accepted", e)
		}
		if _, e := os.Lstat(c.target); e != nil {
			t.Fatal(c.name, "unlinked", e)
		}
		if e := os.Remove(c.target); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{provenance, memory, outside} {
		var st unix.Stat_t
		if e := unix.Lstat(p, &st); e != nil || st.Nlink != 1 {
			t.Fatal("link count changed", p, st.Nlink, e)
		}
	}
	if got, e := s.Verify(ctx, m.CheckpointID, m.SHA256()); e != nil || got != m.Canonical() {
		t.Fatal("store did not recover after refused objects were removed", e)
	}
}
