package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSEC82SnapshotIntentAtJournalLimit(t *testing.T) {
	dir, err := snapshotDirectory(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := snapshotTestRecord()
	id := r.Command.SnapshotID
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	// Put the closing brace at the last allowed byte so a short read cannot
	// accidentally pass by dropping only trailing whitespace.
	const limit = 65536
	if len(raw) > limit {
		t.Fatal("fixture exceeds the journal limit")
	}
	raw = append(bytes.Repeat([]byte(" "), limit-len(raw)), raw...)
	path := filepath.Join(dir, id+".intent.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]snapshotState{id: {IntentSeen: true, Intent: r}}
	for range 2 {
		got, err := readSnapshots(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected snapshot intent after replay: %+v", got)
		}
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !bytes.Equal(observed, raw) {
		t.Fatal("snapshot replay changed the original record")
	}
}

func TestSEC82MixedExportJournalReplay(t *testing.T) {
	ws := t.TempDir()
	f := &PersistentFleet{p: Profile{Workspace: ws}}
	c := exportTestCommand()
	d := ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	terminal, err := f.ReleaseSnapshotExport(t.Context(), c, d)
	if err != nil {
		t.Fatal(err)
	}
	if terminal.State != "released" || !reflect.DeepEqual(terminal.Decision, &d) {
		t.Fatal("missing cancellation decision")
	}
	other := c
	other.PublicationID = strings.Repeat("e", 32)
	other.OperationID = strings.Repeat("f", 32)
	status := ExportStatus{Version: 1, Command: other, CommandSHA256: other.SHA256(), State: "preparing"}
	if err := writeExport(ws, status); err != nil {
		t.Fatal(err)
	}
	root := retainedDiskSeal{Bytes: other.Source.Root.Bytes, SHA256: other.Source.Root.SHA256, Device: 1, Inode: 2}
	data := retainedDiskSeal{Bytes: other.Source.Data.Bytes, SHA256: other.Source.Data.SHA256, Device: 1, Inode: 3}
	seal := exportSeal{CommandSHA256: other.SHA256(), Root: root, Data: data}
	if err := snapshotWrite(filepath.Join(ws, "snapshot-exports"), other.PublicationID+".seal.json", seal); err != nil {
		t.Fatal(err)
	}
	status.State = "prepared"
	if err := writeExport(ws, status); err != nil {
		t.Fatal(err)
	}
	want := map[string]ExportStatus{c.PublicationID: terminal, other.PublicationID: status}
	for range 2 {
		got, err := readExports(ws)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected mixed export replay: %+v", got)
		}
	}
}
