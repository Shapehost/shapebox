package hostruntime

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// The S0 residue facts of one suspend of checkpoint "c…c" with a 512 MiB
// guest and a 3 GiB disk. Runtime files belong to uid/gid 100000; capture
// staging belongs to the helper (uid 0).
const residueCheckpoint = "cccccccccccccccccccccccccccccccc"

func residueBase() suspendResidueFacts {
	return suspendResidueFacts{CheckpointID: residueCheckpoint, Intent: true, RuntimeUID: 100000, RuntimeGID: 100000, HelperUID: 0, MemoryBytes: 512 << 20, DiskBytes: 3072 << 20}
}

var residueInode uint64 = 1000

func jailFile(kind string, size int64) suspendResidueFile {
	residueInode++
	return suspendResidueFile{Name: "checkpoint-" + residueCheckpoint + "-" + kind + ".bin", Mode: sIFREG | 0o600, UID: 100000, GID: 100000, Nlink: 1, Size: size, Device: 64784, Inode: residueInode}
}
func captureFile(name string, size int64) suspendResidueFile {
	residueInode++
	return suspendResidueFile{Name: name, Mode: sIFREG | 0o600, UID: 0, GID: 0, Nlink: 1, Size: size, Device: 64784, Inode: residueInode}
}

var (
	ownerRunning = suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Running"}
	ownerPaused  = suspendResidueOwner{Session: true, IdentityEqual: true, VMState: "Paused"}
)

// residueRow is one return after the durable intent
// (persistent_checkpoint_manager.go:175) or after the capture's point of no
// return (checkpoint_backend_linux.go:162), with the durable and live state it
// leaves and the class the design assigns (§2).
type residueRow struct {
	at    string
	facts func(*suspendResidueFacts)
	want  SuspendResidueClass
}

func capturedAll(f *suspendResidueFacts) {
	f.CaptureDir = true
	f.Capture = []suspendResidueFile{captureFile(checkpoint.RootFileName, 3072<<20), captureFile(checkpoint.DataFileName, 3072<<20), captureFile(checkpoint.MemoryFileName, 512<<20), captureFile(checkpoint.StateFileName, 14749)}
}

func residueReturnTable() []residueRow {
	running := func(f *suspendResidueFacts) { f.Owner = ownerRunning }
	paused := func(f *suspendResidueFacts) { f.Owner = ownerPaused }
	emptyCapture := func(f *suspendResidueFacts) { f.Owner = ownerRunning; f.CaptureDir = true }
	with := func(fs ...func(*suspendResidueFacts)) func(*suspendResidueFacts) {
		return func(f *suspendResidueFacts) {
			for _, x := range fs {
				x(f)
			}
		}
	}
	published := func(f *suspendResidueFacts) {
		f.Store = checkpoint.PublicationTrace{Provenance: true, Directory: true, Verified: true}
	}
	exited := func(f *suspendResidueFacts) {
		f.Store = checkpoint.PublicationTrace{Provenance: true, Directory: true, Verified: true, Ownership: true, SourceExit: true}
		f.Owner = suspendResidueOwner{}
	}
	return []residueRow{
		// Manager, before the capture.
		{"manager:180 cancelGuestExec", running, SuspendResidueRunningUnpublished},
		// CaptureCheckpoint before the point of no return (pre_pause).
		{"capture:127 compatibility", running, SuspendResidueRunningUnpublished},
		{"capture:130 space", running, SuspendResidueRunningUnpublished},
		{"capture:133 inspect", running, SuspendResidueRunningUnpublished},
		{"capture:137 mkdir parent", running, SuspendResidueRunningUnpublished},
		{"capture:140 trusted parent", running, SuspendResidueRunningUnpublished},
		{"capture:144 mkdir capture", running, SuspendResidueRunningUnpublished},
		{"capture:147 sync parent", emptyCapture, SuspendResidueRunningUnpublished},
		{"capture:151 compatibility again", emptyCapture, SuspendResidueRunningUnpublished},
		{"capture:155 clock capability", emptyCapture, SuspendResidueRunningUnpublished},
		{"capture:159 network observation", emptyCapture, SuspendResidueRunningUnpublished},
		// pauseAndSnapshot.
		{"pause:573 Pause cut, not applied", emptyCapture, SuspendResidueRunningUnpublished},
		{"pause:573 Pause cut, applied", with(emptyCapture, paused), SuspendResiduePausedUnpublished},
		{"pause:576 paused check", with(emptyCapture, paused), SuspendResiduePausedUnpublished},
		{"pause:579 outputs present", with(emptyCapture, paused, func(f *suspendResidueFacts) { f.Jail = []suspendResidueFile{jailFile("memory", 512<<20)} }), SuspendResiduePausedUnpublished},
		{"pause:582 snapshot create cut (W3″)", with(emptyCapture, paused, func(f *suspendResidueFacts) {
			f.Jail = []suspendResidueFile{jailFile("memory", 536870912), jailFile("state", 14749)}
		}), SuspendResiduePausedUnpublished},
		{"pause:582 snapshot create cut, state not yet created", with(emptyCapture, paused, func(f *suspendResidueFacts) { f.Jail = []suspendResidueFile{jailFile("memory", 0)} }), SuspendResiduePausedUnpublished},
		// The copy loop (checkpoint_backend_linux.go:187-262).
		{"copy:root", with(paused, func(f *suspendResidueFacts) {
			f.CaptureDir = true
			f.Jail = []suspendResidueFile{jailFile("memory", 512<<20), jailFile("state", 14749)}
			f.Capture = []suspendResidueFile{captureFile(checkpoint.RootFileName, 1<<20)}
		}), SuspendResiduePausedUnpublished},
		{"copy:memory partial", with(paused, func(f *suspendResidueFacts) {
			f.CaptureDir = true
			f.Jail = []suspendResidueFile{jailFile("memory", 512<<20), jailFile("state", 14749)}
			f.Capture = []suspendResidueFile{captureFile(checkpoint.RootFileName, 3072<<20), captureFile(checkpoint.DataFileName, 3072<<20), captureFile(checkpoint.MemoryFileName, 7<<20)}
		}), SuspendResiduePausedUnpublished},
		{"copy:memory unlinked, state copying", with(paused, func(f *suspendResidueFacts) {
			f.CaptureDir = true
			f.Jail = []suspendResidueFile{jailFile("state", 14749)}
			f.Capture = []suspendResidueFile{captureFile(checkpoint.RootFileName, 3072<<20), captureFile(checkpoint.DataFileName, 3072<<20), captureFile(checkpoint.MemoryFileName, 512<<20), captureFile(checkpoint.StateFileName, 0)}
		}), SuspendResiduePausedUnpublished},
		{"capture:263 final paused check", with(paused, capturedAll), SuspendResiduePausedUnpublished},
		{"capture:266 sync capture", with(paused, capturedAll), SuspendResiduePausedUnpublished},
		{"manager:191 network check", with(paused, capturedAll), SuspendResiduePausedUnpublished},
		// store.Publish boundaries (store.go:537, 561, 565, 577, 582) and its
		// failure after provenance, which removes the stage.
		{"publish:537 artifacts synced", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Store = checkpoint.PublicationTrace{Stage: true} }), SuspendResiduePublicationTraced},
		{"publish:561 manifest synced", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Store = checkpoint.PublicationTrace{Stage: true} }), SuspendResiduePublicationTraced},
		{"publish:565 stage synced", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Store = checkpoint.PublicationTrace{Stage: true} }), SuspendResiduePublicationTraced},
		{"publish:577 provenance durable", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Store = checkpoint.PublicationTrace{Stage: true, Provenance: true} }), SuspendResiduePublicationTraced},
		{"publish:574 canceled after provenance", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Store = checkpoint.PublicationTrace{Provenance: true} }), SuspendResiduePublicationTraced},
		{"publish:582 renamed", with(paused, capturedAll, published), SuspendResiduePublicationTraced},
		{"publish:582 renamed, helper restarted", with(capturedAll, published), SuspendResiduePublicationTraced},
		// After publication.
		{"manager:200 CheckpointExit", with(paused, capturedAll, published), SuspendResiduePublicationTraced},
		{"manager:210 RecordSourceExit before rename", with(capturedAll, published), SuspendResiduePublicationTraced},
		{"manager:210 RecordSourceExit ambiguous commit", with(capturedAll, exited), SuspendResidueSourceExited},
		{"manager:213-240 resume-exit bookkeeping", with(capturedAll, exited), SuspendResidueSourceExited},
		{"manager:242 result validation", with(capturedAll, exited), SuspendResidueSourceExited},
		{"manager:245 receipt write", with(capturedAll, exited), SuspendResidueSourceExited},
		// Any R0/R1 followed by a helper restart, a VMM crash or a replaced
		// owner (§1.4).
		{"R1 then helper restart", with(paused, capturedAll, func(f *suspendResidueFacts) { f.Owner = suspendResidueOwner{} }), SuspendResidueOwnerLost},
		{"R1 then VMM exit", with(paused, func(f *suspendResidueFacts) { f.Owner.PIDFDReadable = true; f.Owner.VMState = "" }), SuspendResidueOwnerLost},
		{"R0 then replaced owner", with(running, func(f *suspendResidueFacts) { f.Owner.IdentityEqual = false }), SuspendResidueOwnerLost},
	}
}

// TestSuspendResidueClassForEveryReturnAfterIntent maps every return after the
// durable suspend intent to the class the design assigns (S0).
func TestSuspendResidueClassForEveryReturnAfterIntent(t *testing.T) {
	for _, row := range residueReturnTable() {
		t.Run(row.at, func(t *testing.T) {
			f := residueBase()
			row.facts(&f)
			got, residue, err := classifySuspendResidue(f)
			if err != nil || got != row.want {
				t.Fatalf("class %q, %v; want %q", got, err, row.want)
			}
			if len(residue) != len(f.Jail)+len(f.Capture) {
				t.Fatalf("residue %v does not list every object", residue)
			}
			for _, r := range residue {
				if !strings.HasPrefix(r.Name, "jail/checkpoint-"+residueCheckpoint+"-") && !strings.HasPrefix(r.Name, "capture/") {
					t.Fatalf("residue name %q", r.Name)
				}
			}
		})
	}
}

// Only an unsettled suspend has a residue class.
func TestSuspendResidueNeedsAnUnsettledIntent(t *testing.T) {
	for name, mutate := range map[string]func(*suspendResidueFacts){
		"no intent":  func(f *suspendResidueFacts) { f.Intent = false },
		"receipt":    func(f *suspendResidueFacts) { f.Receipt = true },
		"bad id":     func(f *suspendResidueFacts) { f.CheckpointID = "C" },
		"no session": func(f *suspendResidueFacts) { f.Owner = suspendResidueOwner{}; f.Receipt = true },
	} {
		f := residueBase()
		f.Owner = ownerPaused
		mutate(&f)
		if c, _, err := classifySuspendResidue(f); !errors.Is(err, ErrInvalid) || c != "" {
			t.Fatalf("%s: %q %v", name, c, err)
		}
	}
}

// An Inspect that got no answer (a snapshot create may still run) is no
// class: nothing may act on it.
func TestSuspendResidueUnansweredInspectIsNoClass(t *testing.T) {
	f := residueBase()
	f.Owner = suspendResidueOwner{Session: true, IdentityEqual: true}
	f.Jail = []suspendResidueFile{jailFile("memory", 1<<20)}
	if c, r, err := classifySuspendResidue(f); !errors.Is(err, errSuspendResidueUndecided) || c != "" || r != nil {
		t.Fatalf("%q %v %v", c, r, err)
	}
}

// LNX-23: a failed pidfd probe is neither alive nor exited. Whatever else the
// owner facts say, and whatever the store recorded, nothing is classified, so
// no owner_lost or source_exited answer can license a removal.
func TestSuspendResidueUnknownOwnerLivenessIsNoClass(t *testing.T) {
	for _, store := range []checkpoint.PublicationTrace{{}, {Verified: true, SourceExit: true}} {
		for _, owner := range []suspendResidueOwner{{Session: true, Unknown: true}, {Session: true, Unknown: true, IdentityEqual: true, VMState: "Paused"}} {
			f := residueBase()
			f.Store = store
			f.Owner = owner
			f.Jail = []suspendResidueFile{jailFile("memory", 512<<20), jailFile("state", 14749)}
			if c, r, err := classifySuspendResidue(f); !errors.Is(err, errSuspendResidueUndecided) || c != "" || r != nil {
				t.Fatalf("store %+v owner %+v: %q %v %v", store, owner, c, r, err)
			}
		}
	}
}

// Mutant "treat a readable pidfd as alive": a session whose pidfd polled
// readable is an exited VMM, even if Inspect still had an answer cached or
// the identity record matched.
func TestSuspendResidueReadablePIDFDIsOwnerLost(t *testing.T) {
	f := residueBase()
	f.Owner = suspendResidueOwner{Session: true, IdentityEqual: true, PIDFDReadable: true, VMState: "Paused"}
	f.Jail = []suspendResidueFile{jailFile("memory", 512<<20), jailFile("state", 14749)}
	if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueOwnerLost {
		t.Fatalf("%q %v, want owner_lost", c, err)
	}
	f.Owner.VMState = "Running"
	f.Jail = nil
	if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueOwnerLost {
		t.Fatalf("running: %q %v, want owner_lost", c, err)
	}
}

// Mutant "accept nlink > 1": a hard-linked output or capture file has another
// name the removal would not cover, so the case is unclassifiable.
func TestSuspendResidueRefusesHardLinkedObject(t *testing.T) {
	f := residueBase()
	f.Owner = ownerPaused
	linked := jailFile("memory", 512<<20)
	linked.Nlink = 2
	f.Jail = []suspendResidueFile{linked}
	if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueUnclassifiable {
		t.Fatalf("jail: %q %v", c, err)
	}
	f = residueBase()
	f.Owner = ownerPaused
	capturedAll(&f)
	f.Capture[2].Nlink = 2
	if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueUnclassifiable {
		t.Fatalf("capture: %q %v", c, err)
	}
}

// Mutant "accept a residue name outside the fixed set": another checkpoint's
// output in the jail, or any other name in the capture directory.
func TestSuspendResidueRefusesNameOutsideFixedSet(t *testing.T) {
	for name, mutate := range map[string]func(*suspendResidueFacts){
		"another checkpoint's output": func(f *suspendResidueFacts) {
			other := jailFile("memory", 1<<20)
			other.Name = "checkpoint-" + strings.Repeat("e", 32) + "-memory.bin"
			f.Jail = []suspendResidueFile{other}
		},
		"capture stray name": func(f *suspendResidueFacts) {
			f.CaptureDir = true
			f.Capture = []suspendResidueFile{captureFile("manifest.json", 10)}
		},
		"capture jail-style name": func(f *suspendResidueFacts) {
			f.CaptureDir = true
			f.Capture = []suspendResidueFile{captureFile("checkpoint-"+residueCheckpoint+"-memory.bin", 10)}
		},
		"jail capture-style name": func(f *suspendResidueFacts) {
			x := jailFile("memory", 10)
			x.Name = checkpoint.MemoryFileName
			f.Jail = []suspendResidueFile{x}
		},
	} {
		f := residueBase()
		f.Owner = ownerPaused
		mutate(&f)
		if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueUnclassifiable {
			t.Fatalf("%s: %q %v", name, c, err)
		}
	}
}

// Each residue identity rule is checked separately.
func TestSuspendResidueIdentityRules(t *testing.T) {
	for name, mutate := range map[string]func(*suspendResidueFile){
		"symlink":         func(x *suspendResidueFile) { x.Mode = 0o120777 },
		"directory":       func(x *suspendResidueFile) { x.Mode = 0o040700 },
		"owner":           func(x *suspendResidueFile) { x.UID = 0 },
		"group":           func(x *suspendResidueFile) { x.GID = 0 },
		"over memory":     func(x *suspendResidueFile) { x.Size = 512<<20 + 1 },
		"negative size":   func(x *suspendResidueFile) { x.Size = -1 },
		"no inode":        func(x *suspendResidueFile) { x.Inode = 0 },
		"no links (gone)": func(x *suspendResidueFile) { x.Nlink = 0 },
	} {
		f := residueBase()
		f.Owner = ownerPaused
		x := jailFile("memory", 512<<20)
		mutate(&x)
		f.Jail = []suspendResidueFile{x}
		if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueUnclassifiable {
			t.Fatalf("%s: %q %v", name, c, err)
		}
	}
	// The state output is bound by 64 MiB, a capture disk by the disk size,
	// and capture files belong to the helper, not the runtime.
	f := residueBase()
	f.Owner = ownerPaused
	f.Jail = []suspendResidueFile{jailFile("state", 64<<20+1)}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResidueUnclassifiable {
		t.Fatal("oversized state output accepted", c)
	}
	f = residueBase()
	f.Owner = ownerPaused
	f.CaptureDir = true
	f.Capture = []suspendResidueFile{captureFile(checkpoint.RootFileName, 3072<<20+1)}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResidueUnclassifiable {
		t.Fatal("oversized capture disk accepted", c)
	}
	f = residueBase()
	f.Owner = ownerPaused
	f.CaptureDir = true
	runtimeOwned := captureFile(checkpoint.StateFileName, 10)
	runtimeOwned.UID = 100000
	f.Capture = []suspendResidueFile{runtimeOwned}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResidueUnclassifiable {
		t.Fatal("runtime-owned capture staging accepted", c)
	}
	f = residueBase()
	f.Owner = ownerPaused
	f.Capture = []suspendResidueFile{captureFile(checkpoint.StateFileName, 10)}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResidueUnclassifiable {
		t.Fatal("capture files without their directory accepted", c)
	}
	f = residueBase()
	f.Owner = ownerPaused
	f.Jail = []suspendResidueFile{jailFile("memory", 1), jailFile("memory", 1)}
	f.Jail[1].Inode = f.Jail[0].Inode + 7
	if c, _, _ := classifySuspendResidue(f); c != SuspendResidueUnclassifiable {
		t.Fatal("duplicate residue name accepted", c)
	}
}

// A running guest never had a snapshot: any residue with it is foreign; a
// foreign journal record, a recorded exit with a live source, and an unknown
// VM state are unclassifiable too.
func TestSuspendResidueUnclassifiable(t *testing.T) {
	for name, mutate := range map[string]func(*suspendResidueFacts){
		"running with outputs": func(f *suspendResidueFacts) {
			f.Owner = ownerRunning
			f.Jail = []suspendResidueFile{jailFile("memory", 1)}
		},
		"running with capture files": func(f *suspendResidueFacts) {
			f.Owner = ownerRunning
			capturedAll(f)
		},
		"foreign journal": func(f *suspendResidueFacts) { f.Owner = ownerPaused; f.Foreign = true },
		"source exit, owner alive": func(f *suspendResidueFacts) {
			f.Owner = ownerPaused
			f.Store = checkpoint.PublicationTrace{Directory: true, Verified: true, Ownership: true, SourceExit: true}
		},
		"unknown vm state": func(f *suspendResidueFacts) { f.Owner = ownerPaused; f.Owner.VMState = "Not started" },
	} {
		f := residueBase()
		mutate(&f)
		if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResidueUnclassifiable {
			t.Fatalf("%s: %q %v", name, c, err)
		}
	}
	// A stage beside a recorded exit is still only a trace (R2), never R3.
	f := residueBase()
	f.Store = checkpoint.PublicationTrace{Stage: true, Directory: true, Verified: true, Ownership: true, SourceExit: true}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResiduePublicationTraced {
		t.Fatal("stage with exit", c)
	}
	// Unverified directory with an ownership record is a trace, not R3.
	f = residueBase()
	f.Store = checkpoint.PublicationTrace{Directory: true, Ownership: true, SourceExit: true}
	if c, _, _ := classifySuspendResidue(f); c != SuspendResiduePublicationTraced {
		t.Fatal("unverified exit", c)
	}
}

// Every store trace alone, with an exact live paused owner, is R2: mutants
// that drop the stage or the provenance check in the classifier are killed
// here (the store's own reader is pinned in internal/checkpoint).
func TestSuspendResidueEachStoreTraceIsPublicationTraced(t *testing.T) {
	for name, trace := range map[string]checkpoint.PublicationTrace{
		"stage":      {Stage: true},
		"provenance": {Provenance: true},
		"directory":  {Directory: true},
		"ownership":  {Ownership: true},
	} {
		f := residueBase()
		f.Owner = ownerPaused
		f.Store = trace
		if c, _, err := classifySuspendResidue(f); err != nil || c != SuspendResiduePublicationTraced {
			t.Fatalf("%s: %q %v", name, c, err)
		}
	}
}
