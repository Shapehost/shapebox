//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// A durable directory scan trusts every record it reads, so every record's
// bytes and its directory entry must be durable before the scan returns. The
// scan fsyncs each record as it reads it and the directory exactly once,
// after the last record was read. One directory fsync per record would be the
// same guarantee at N times the cost: on ext4 every directory fsync forces a
// full journal commit, and these scans run on every fleet operation (fleet
// entries) or over up to 2048 records (smoke journal).
func TestJournalDirectoryScansFsyncTheDirectoryOnceAfterReading(t *testing.T) {
	const n = 3
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%032x", i+1)
	}
	rows := []struct {
		name string
		run  func(t *testing.T) (dir string, records []string, scan func() error)
	}{
		{"scanJournal", func(t *testing.T) (string, []string, func() error) {
			root, _ := hjRootDir(t, "journal")
			dir := filepath.Join(root, "journal")
			var names []string
			for _, id := range ids {
				f := FenceReceipt{Version: 1, Scope: "linux_smoke_fence", OperationID: id, ProfileSHA256: strings.Repeat("a", 64), CreatedAt: time.Now().UTC()}
				if err := writeExclusive(dir, id+".fence.json", f); err != nil {
					t.Fatal(err)
				}
				names = append(names, id+".fence.json")
			}
			return dir, names, func() error {
				j, err := scanJournal(t.Context(), dir, false, true, smokeJournal)
				if err == nil && len(j.Fences) != n {
					err = fmt.Errorf("scan returned %d fences", len(j.Fences))
				}
				return err
			}
		}},
		{"fleet.entries", func(t *testing.T) (string, []string, func() error) {
			root, _ := hjRootDir(t, "fleet")
			f := &PersistentFleet{dir: filepath.Join(root, "fleet"), limits: FleetLimits{UIDBase: 100000, GIDBase: 200000}}
			var names []string
			for i, id := range ids {
				v := fleetEntry{Version: 1, OperationID: id, Owner: id, CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: profileHash(f.p), RuntimeUID: 100000 + uint32(i), RuntimeGID: 200000 + uint32(i), NetworkMode: "isolated_no_nic"}
				if err := writeExclusive(f.dir, id+".json", v); err != nil {
					t.Fatal(err)
				}
				names = append(names, id+".json")
			}
			return f.dir, names, func() error {
				entries, err := f.entries()
				if err == nil && len(entries) != n {
					err = fmt.Errorf("fleet returned %d entries", len(entries))
				}
				return err
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			dir, records, scan := row.run(t)
			log, err := hjLogOps(t, scan)
			if err != nil {
				t.Fatal("scan", err)
			}
			ino := hjInode(t, dir)
			lastRead, barriers, barrier := -1, 0, -1
			read := map[string]bool{}
			for i, op := range log.ops {
				for _, name := range records {
					if op.Kind == "fsync" && op.Label == "read:"+name {
						read[name] = true
						lastRead = i
					}
				}
				if op.Kind == "dirfsync" && log.ino[i] == ino {
					barriers++
					barrier = i
				}
			}
			if len(read) != len(records) {
				t.Fatalf("scan fsynced %d of %d records: %v", len(read), len(records), log.ops)
			}
			if barriers != 1 {
				t.Fatalf("scan fsynced its directory %d times, want exactly once: %v", barriers, log.ops)
			}
			if barrier < lastRead {
				t.Fatalf("directory barrier (op %d) precedes the last record read (op %d)", barrier, lastRead)
			}
		})
	}
}

// Every production function that reads a journal record without its own
// directory barrier (readJournalFile, readCheckpointCleanupData) must issue
// syncDir itself, after the last such read. The one exception is the
// checkpoint projection, which barriers before it reads, under the workspace
// lock. Removing any scan's barrier fails here even where no fixture can
// build valid records for that scan.
func TestJournalScanReadersBarrierTheirDirectory(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	helpers := map[string]bool{"readJournalMode": true, "readJournalFile": true, "readCheckpointCleanupFile": true, "readCheckpointCleanupData": true, "readQualificationProvenance": true, "readQualificationProvenanceData": true, "readQualificationProvenanceMode": true, "readQualificationAcceptanceData": true, "readQualificationAcceptanceMode": true}
	readers := map[string]string{"readJournalFile": "syncDir", "readCheckpointCleanupData": "syncDir", "readQualificationProvenanceData": "qualificationCaptureBarrier", "readQualificationAcceptanceData": "qualificationCaptureBarrier"}
	before := map[string]bool{"readCheckpointAccountingProjectionIn": true}
	// SEC-90 slice 3: the persistent-checkpoints journal's barrier-less reads
	// are methods of the journal it holds (j.readFile, j.cleanupData, and
	// readJournalAt below a descriptor); their barrier is j.sync() or
	// syncJournalDir on the same descriptor.
	methods := map[string]string{"readFile": "sync", "cleanupData": "sync"}
	readers["readJournalAt"] = "syncJournalDir"
	fset := token.NewFileSet()
	checked := 0
	declared := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil {
				declared[fn.Name.Name] = true
			}
			if !ok || fn.Body == nil || helpers[fn.Name.Name] {
				continue
			}
			// The journal's own barrier-less reads are the primitives the
			// rule is about, as readJournalFile is.
			if fn.Recv != nil && methods[fn.Name.Name] != "" {
				continue
			}
			// A read is keyed by its barrier and the directory it reads from
			// (the first argument of its filepath.Join, or the capture pin);
			// a barrier counts only for that same directory expression.
			type key struct{ barrier, dir string }
			reads, barriers := map[key][]token.Pos{}, map[key][]token.Pos{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					recv := types.ExprString(sel.X)
					if b, ok := methods[sel.Sel.Name]; ok {
						reads[key{b, recv}] = append(reads[key{b, recv}], call.Pos())
					}
					barriers[key{sel.Sel.Name, recv}] = append(barriers[key{sel.Sel.Name, recv}], call.Pos())
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || len(call.Args) == 0 {
					return true
				}
				if b, ok := readers[id.Name]; ok {
					dir := call.Args[0]
					if join, ok := dir.(*ast.CallExpr); ok && types.ExprString(join.Fun) == "filepath.Join" && len(join.Args) > 0 {
						dir = join.Args[0]
					}
					reads[key{b, types.ExprString(dir)}] = append(reads[key{b, types.ExprString(dir)}], call.Pos())
				}
				barriers[key{id.Name, types.ExprString(call.Args[0])}] = append(barriers[key{id.Name, types.ExprString(call.Args[0])}], call.Pos())
				return true
			})
			for k, at := range reads {
				checked++
				ok = false
				for _, b := range barriers[k] {
					if b > at[len(at)-1] || before[fn.Name.Name] && b < at[0] {
						ok = true
					}
				}
				if !ok {
					t.Errorf("%s (%s) reads journal records from %s without %s(%s) after its last read", fn.Name.Name, fset.Position(fn.Pos()), k.dir, k.barrier, k.dir)
				}
			}
		}
	}
	// Every name in the tables must still be a package function: a renamed
	// reader or barrier would otherwise drop out of the scan silently.
	var stale []string
	for _, table := range []map[string]bool{helpers, before} {
		for n := range table {
			if !declared[n] {
				stale = append(stale, n)
			}
		}
	}
	for r, b := range readers {
		for _, n := range []string{r, b} {
			if !declared[n] {
				stale = append(stale, n)
			}
		}
	}
	sort.Strings(stale)
	for _, n := range stale {
		t.Errorf("guard table names function %s, which no longer exists (table is stale)", n)
	}
	if checked < 12 {
		t.Fatalf("checked only %d scan functions; run from the package directory", checked)
	}
}

// Qualification provenance gates transition launches (transition evidence)
// and is reported by lookups and the acceptance replay. Each of those reads
// must make the record's directory entry durable before it counts.
func TestQualificationProvenanceReadsBarrierTheCaptureDirectory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("qualification fixtures use the root home directory")
	}
	f, p, c, s := provenanceAcceptanceFixture(t)
	sign := func() executiongrant.Grant {
		now := time.Now().UTC()
		g, err := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if _, err := f.AcceptQualificationProvenance(context.Background(), c, sign(), s.PublicKey()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.p.Workspace, "qualification-provenance")
	rows := []struct {
		name string
		run  func() error
	}{
		{"LookupQualificationProvenance", func() error {
			_, err := f.LookupQualificationProvenance(context.Background(), p.Receipt.OperationID)
			return err
		}},
		{"AcceptQualificationProvenance replay", func() error {
			_, err := f.AcceptQualificationProvenance(context.Background(), c, sign(), s.PublicKey())
			return err
		}},
		{"readQualificationAcceptance", func() error {
			pin, err := pinQualificationWorkspace(f.p.Workspace)
			if err != nil {
				return err
			}
			defer pin.Close()
			_, found, err := readQualificationAcceptance(pin, p, s.PublicKey())
			if err == nil && !found {
				err = errors.New("acceptance not found")
			}
			return err
		}},
		{"LookupAcceptedQualificationProvenance", func() error {
			_, _, err := f.LookupAcceptedQualificationProvenance(context.Background(), p.Receipt.OperationID, s.PublicKey())
			return err
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			log, err := hjLogOps(t, row.run)
			if err != nil {
				t.Fatal(err)
			}
			if !log.dirSynced(hjInode(t, dir)) {
				t.Fatalf("reported a qualification record without a directory barrier: %v", log.ops)
			}
		})
	}
}

// A capture or acceptance whose data fsync failed must never be accepted
// later (fsync poisoning, as D4): the writer empties it, so the replay and
// every reader refuse it.
func TestQualificationProvenanceFailedFsyncIsNeverAccepted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("qualification fixtures use the root home directory")
	}
	inject := func(t *testing.T, label string, run func() error) {
		t.Helper()
		if durableHook != nil {
			t.Fatal("hook installed")
		}
		hit := false
		durableHook = func(op durableOp) error {
			if !op.Done && op.Kind == "fsync" && op.Label == label {
				hit = true
				return unix.EIO
			}
			return nil
		}
		err := run()
		durableHook = nil
		if !hit || !errors.Is(err, unix.EIO) {
			t.Fatalf("injection at %s: hit=%v err=%v", label, hit, err)
		}
	}
	t.Run("capture", func(t *testing.T) {
		root, lane, observe, execute := qualificationProvenanceFixture(t)
		inject(t, "qualification:"+testID+".capture.json", func() error {
			_, err := captureQualification(context.Background(), root, lane, testID, observe, execute)
			return err
		})
		pin, err := pinQualificationWorkspace(root.Workspace)
		if err != nil {
			t.Fatal(err)
		}
		defer pin.Close()
		if _, err = readQualificationProvenance(pin, testID); err == nil {
			t.Fatal("reader accepted a capture whose data fsync failed")
		}
	})
	t.Run("acceptance", func(t *testing.T) {
		f, _, c, s := provenanceAcceptanceFixture(t)
		sign := func() executiongrant.Grant {
			now := time.Now().UTC()
			g, err := s.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			return g
		}
		inject(t, "qualification:"+c.ChallengeID+".accepted.json", func() error {
			_, err := f.AcceptQualificationProvenance(context.Background(), c, sign(), s.PublicKey())
			return err
		})
		if _, err := f.AcceptQualificationProvenance(context.Background(), c, sign(), s.PublicKey()); err == nil {
			t.Fatal("replay accepted an acceptance whose data fsync failed")
		}
	})
}
