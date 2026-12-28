package checkpoint

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// Package tests model the store in isolation, often in crash children that
// cannot share the parent's lock, so they bind an unchecked token. The real
// proof is exercised by owner_lock_linux_test.go and by every hostruntime test.
func init() { ownerLockTestMode = true }

func testOwner() OwnerLock { return OwnerLock{unchecked: true} }

// storeMutations is every Store method that changes durable store state.
var storeMutations = []string{
	"BeginExportHold", "ReleaseExportHold", "Relinquish",
	// Lookup confirms durability under the owner lock and can sweep orphan temporaries.
	"CollectRelinquished", "LookupRelinquishedCollection",
	"Publish", "Collect", "CollectOrdinaryTerminal", "CollectTransition", "CollectDamaged", "RetireDamaged",
	"RecordSourceExit", "ClaimResume", "RecordResumeRunning", "RecordResumeExit", "Retire",
	"RecordUnlaunchedResumeRetirement", "ClaimTransitionResume", "RecordTransitionAmbiguousRetirement",
	"RetireAfterResumeDisposals", "CollectAfterResumeDisposals", "RecordTransitionRunning", "RecordTransitionExit",
	"RecordTransitionUnlaunchedRetirement", "RetireTransition",
}

// readerMethods is the complete exported method set of *Reader. A new method
// must be classified: a read here, or a mutation on Store (storeMutations).
var readerMethods = []string{
	// DiagnoseDamage (CKP-10 S1) reads under the store lock without even the
	// orphan sweep (TestDamageReaderLeavesOrphanTemporaries).
	"DiagnoseDamage",
	// Both inspection paths use withLockedNoSweep and leave publication ownership unchanged.
	"InspectDamageEvidence", "InspectCleanupDamage",
	// Recheck the journal after waiting for a grant, also without a sweep.
	"VerifyDamageSourceExit", "VerifyMissingManifestHold",
	"Close", "InspectDiskRecovery", "LookupTransitionOwnership", "Ownership", "OwnershipDiskRecovery",
	// PublicationTrace (CKP-105 S0) only stats and reads; it does not even
	// sweep (TestPublicationTraceRefusesForeignObjectsAndChangesNothing).
	"PublicationTrace",
	"ReadCollectionMetadata", "ReadOrdinaryTerminalCollectionMetadata", "ReadOwnershipMetadata",
	"ReadPublicationMetadata", "ReadTransitionCollectionMetadata", "ReadTransitionOwnershipMetadata",
	// ReadTransitionPublicationMetadata (CKP-114) reads under withLocked only.
	"ReadTransitionPublicationMetadata",
	"ValidateOrdinaryTerminalPublicationStage", "Verify", "VerifyDiskRecovery",
}

func methodNames(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumMethod(); i++ {
		out = append(out, t.Method(i).Name)
	}
	sort.Strings(out)
	return out
}

func TestReaderHasNoMutations(t *testing.T) {
	got := methodNames(reflect.TypeOf(&Reader{}))
	want := append([]string(nil), readerMethods...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("*Reader methods = %v, want exactly %v", got, want)
	}
	store := map[string]bool{}
	for _, name := range methodNames(reflect.TypeOf(&Store{})) {
		store[name] = true
	}
	for _, name := range storeMutations {
		if !store[name] {
			t.Errorf("mutation %s is not a *Store method", name)
		}
	}
	extra := map[string]bool{}
	for _, name := range append(append([]string(nil), readerMethods...), storeMutations...) {
		extra[name] = true
	}
	if runtime.GOOS == "linux" {
		extra["PrepareUnlaunchedRetirement"] = true
	}
	for name := range store {
		if !extra[name] {
			t.Errorf("*Store method %s is unclassified: add it to storeMutations or readerMethods", name)
		}
	}
}

// TestOwnerlessMutationDoesNotCompile builds testdata/ownerless (which ./...
// patterns skip). It calls mutations on a Reader and opens a Store without a
// token. Both must be compile errors: no code reaches a mutation without an
// OwnerLock.
func TestOwnerlessMutationDoesNotCompile(t *testing.T) {
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, e := os.Stat(gobin); e != nil {
		t.Skip("go toolchain not available:", e)
	}
	cmd := exec.Command(gobin, "build", "-o", os.DevNull, "./testdata/ownerless")
	out, e := cmd.CombinedOutput()
	if e == nil {
		t.Fatalf("ownerless mutation compiled:\n%s", out)
	}
	text := string(out)
	for _, want := range []string{
		"not enough arguments in call to checkpoint.Open",
		"r.Publish undefined",
		"r.ClaimResume undefined",
		"r.Collect undefined",
		"r.CollectRelinquished undefined", "r.LookupRelinquishedCollection undefined",
		"r.Relinquish undefined", "r.BeginExportHold undefined", "r.ReleaseExportHold undefined",
		"cannot use r (variable of type *checkpoint.Reader) as *checkpoint.Store value",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("compile output lacks %q:\n%s", want, text)
		}
	}
}
