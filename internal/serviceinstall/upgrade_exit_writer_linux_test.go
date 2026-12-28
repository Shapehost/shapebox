package serviceinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type journalExitInput struct{ File, Raw, Boundary string }

func runJournalExitWriter(t *testing.T) {
	ready := os.NewFile(3, "ready")
	wait := os.NewFile(4, "wait")
	for _, pipe := range []*os.File{ready, wait} {
		info, err := pipe.Stat()
		journalOK(t, err)
		if info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatal("expected supervisor pipes")
		}
		defer pipe.Close()
	}
	root, err := os.Getwd()
	journalOK(t, err)
	if !strings.HasPrefix(filepath.Base(filepath.Dir(root)), "TestUpgradeJournalProcessDeath") {
		t.Fatal("expected isolated process death fixture")
	}
	var in journalExitInput
	journalOK(t, json.NewDecoder(os.Stdin).Decode(&in))
	switch in.Boundary {
	case "before", "written", "file_sync", "dir_sync":
	default:
		t.Fatal("unknown journal boundary")
	}

	data, err := lockData(".")
	journalOK(t, err)
	defer data.Close()
	snapshot, err := scanUpgradeRecords(data)
	journalOK(t, err)
	if len(snapshot.attempts) != 1 {
		t.Fatal("expected one attempt")
	}
	name := snapshot.attempts[0]
	plan := snapshot.records[name]["plan.json"]
	if in.File == "plan.json" && len(snapshot.records[name]) == 0 {
		plan = in.Raw
	}
	if plan == "" || name != "0001-"+hash([]byte(plan)) {
		t.Fatal("unexpected attempt plan")
	}
	pins := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	parent, err := pins.open(data, "service-upgrade", true)
	journalOK(t, err)
	defer parent.Close()
	dir, err := pins.open(parent, name, true)
	journalOK(t, err)
	defer dir.Close()
	for path, stamp := range pins.stamps {
		if snapshot.stamps[path] != stamp {
			t.Fatal("journal changed before append")
		}
	}

	// Only the supervisor can terminate a successful writer. Keep DATA
	// locked and the record open while the supervisor checks the boundary.
	pause := func(boundary string) {
		if in.Boundary != boundary {
			return
		}
		_, err := lockedUpgradeDataStamp(data)
		journalOK(t, err)
		_, err = ready.Write([]byte{'R'})
		journalOK(t, err)
		var b [1]byte
		_, err = wait.Read(b[:])
		t.Fatalf("supervisor released writer at %s (%v)", boundary, err)
	}
	var held *os.File
	fileSynced := false
	syncFile := func(f *os.File) error {
		switch {
		case !fileSynced && f == held:
			pause("written")
			journalOK(t, f.Sync())
			fileSynced = true
			pause("file_sync")
		case fileSynced && f == dir:
			journalOK(t, f.Sync())
			pause("dir_sync")
		default:
			t.Fatal("unexpected journal sync order")
		}
		return nil
	}
	pause("before")
	err = appendStartFile(dir, snapshot, name, in.File, []byte(in.Raw), &held, syncFile)
	t.Fatalf("append returned before process death (%v)", err)
}
