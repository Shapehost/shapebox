package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func fixtureStartOrigin(t *testing.T, data *os.File, node string) upgradeStartOrigin {
	t.Helper()
	root, err := lockedUpgradeDataStamp(data)
	journalOK(t, err)
	marker, err := openUpgradeReportMarker(data)
	journalOK(t, err)
	defer marker.close()
	return startOrigin(node, root, marker)
}

func TestUpgradeNodeHealthAck(t *testing.T) {
	for _, name := range []string{
		"stable", "missing", "torn", "whitespace", "duplicate", "node", "invocation", "generation",
		"sequence", "authorization", "plan", "invalid expected", "missing pending", "changed pending",
		"terminal pending", "ack mode", "pending mode", "wrong owner", "wrong group", "hard link",
		"symlink", "fifo", "temporary", "state mode", "shared lock",
	} {
		calls := 0
		if name == "stable" {
			calls = 1
		}
		t.Run(name, func(t *testing.T) { checkNodeHealthAck(t, name, calls) })
	}
	for _, name := range []string{
		"replaced ack", "replaced pending", "replaced state", "late temporary", "changed bytes",
		"mode drift", "lock lost", "inspection error", "canceled", "sync error", "sync exchange",
	} {
		t.Run(name, func(t *testing.T) { checkNodeHealthAck(t, name, 1) })
	}
}

func checkNodeHealthAck(t *testing.T, name string, wantCalls int) {
	t.Helper()
	j := newUpgradeJournal(t, 0)
	root := j.data.Name()
	journalOK(t, os.Chmod(root, 0700))
	state := root + "/service-agent"
	path := state + "/service-upgrade-ack.json"
	write := func(path string, body []byte) {
		t.Helper()
		journalOK(t, exclusive(path, body, 0400))
		journalOK(t, os.Chown(path, int(UID), int(GID)))
	}
	expected := upgradegrant.HeartbeatAck{
		Version: 1, Node: strings.Repeat("a", 32), Invocation: strings.Repeat("b", 32),
		Generation: hash([]byte("generation")), Sequence: 17,
		Pending: upgradegrant.Pending{Authorization: hash([]byte("authorization")), Plan: hash([]byte("plan"))},
	}
	if name == "invalid expected" {
		expected.Sequence = 0
	}
	observed := expected
	other := hash([]byte("other"))
	switch name {
	case "node":
		observed.Node = strings.Repeat("c", 32)
	case "invocation":
		observed.Invocation = strings.Repeat("d", 32)
	case "generation":
		observed.Generation = other
	case "sequence":
		observed.Sequence++
	case "authorization":
		observed.Pending.Authorization = other
	case "plan":
		observed.Pending.Plan = other
	}
	ack := upgradeJSON(t, observed)
	pending := upgradeJSON(t, expected.Pending)
	switch name {
	case "torn":
		ack = ack[:len(ack)-1]
	case "whitespace":
		ack = append(ack, '\n')
	case "duplicate":
		ack = append([]byte(`{"version":1,`), ack[1:]...)
	case "changed pending":
		pending = bytes.Replace(pending, []byte(expected.Pending.Plan), []byte(other), 1)
	case "terminal pending":
		pending = append(pending[:len(pending)-1], []byte(`,"receipt_sha256":"`+other+`","outcome":"completed"}`)...)
	}
	if name != "missing pending" {
		write(j.pending, pending)
	}
	var origin upgradeStartOrigin
	if name != "missing pending" {
		origin = fixtureStartOrigin(t, j.data, expected.Node)
	}
	switch name {
	case "missing":
	case "fifo":
		journalOK(t, unix.Mkfifo(path, 0400))
		journalOK(t, os.Chown(path, int(UID), int(GID)))
	case "symlink":
		write(state+"/saved", ack)
		journalOK(t, os.Symlink("saved", path))
	default:
		write(path, ack)
	}
	switch name {
	case "ack mode":
		journalOK(t, os.Chmod(path, 0600))
	case "pending mode":
		journalOK(t, os.Chmod(j.pending, 0600))
	case "wrong owner":
		journalOK(t, os.Chown(path, 0, int(GID)))
	case "wrong group":
		journalOK(t, os.Chown(path, int(UID), 0))
	case "hard link":
		journalOK(t, os.Link(path, root+"/alias"))
	case "temporary":
		write(path+".tmp", ack)
	case "state mode":
		journalOK(t, os.Chmod(state, 0750))
	case "shared lock":
		journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_SH))
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	synced := false
	syncState := func(dir *os.File) error {
		if calls != 1 || synced {
			t.Fatal("directory sync outside final review")
		}
		synced = true
		if name == "sync error" {
			return unix.EIO
		}
		if name == "sync exchange" {
			write(path+".new", ack)
			journalOK(t, os.Rename(path+".new", path))
		}
		return dir.Sync()
	}
	err := verifyNodeHealthAck(ctx, j.data, expected, origin, syncState, func(step context.Context) error {
		calls++
		journalOK(t, step.Err())
		switch name {
		case "replaced ack":
			write(path+".new", ack)
			journalOK(t, os.Rename(path+".new", path))
		case "replaced pending":
			write(j.pending+".new", pending)
			journalOK(t, os.Rename(j.pending+".new", j.pending))
		case "replaced state":
			journalOK(t, os.Rename(state, root+"/old"))
			journalOK(t, os.Mkdir(state, 0700))
			journalOK(t, os.Chown(state, int(UID), int(GID)))
			journalOK(t, os.Rename(root+"/old/service-upgrade-ack.json", path))
			journalOK(t, os.Rename(root+"/old/"+upgradeReportMarkerName, j.pending))
		case "late temporary":
			write(path+".tmp", ack)
		case "changed bytes":
			observed.Sequence++
			journalOK(t, os.WriteFile(path, upgradeJSON(t, observed), 0400))
		case "mode drift":
			journalOK(t, os.Chmod(path, 0600))
		case "lock lost":
			journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
		case "inspection error":
			return errors.New("node observation failed")
		case "canceled":
			cancel()
		}
		return nil
	})
	if (name == "stable" || name == "sync error" || name == "sync exchange") && !synced {
		t.Fatal("missed directory sync")
	}
	if calls != wantCalls {
		t.Fatalf("inspection calls %d, want %d", calls, wantCalls)
	}
	if name != "stable" {
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("expected recovery", err)
		}
		return
	}
	journalOK(t, err)
	for file, raw := range map[string][]byte{path: ack, j.pending: pending} {
		got, err := os.ReadFile(file)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("changed health evidence", file, err)
		}
	}
	_, err = lockedUpgradeDataStamp(j.data)
	journalOK(t, err)
	j.refuse(t)
}

func TestUpgradeOrphanAcknowledgement(t *testing.T) {
	for _, name := range []string{"final", "temporary", "dangling"} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 1)
			if _, err := scanInterruptedJournal(j.data); err != nil {
				t.Fatal(err)
			}
			if _, err := scanUpgradeJournal(j.data, nil); err != nil {
				t.Fatal(err)
			}
			path := j.data.Name() + "/service-agent/" + nodeHealthAckName
			if name == "temporary" {
				path += ".tmp"
			}
			if name == "dangling" {
				journalOK(t, os.Symlink("missing", path))
			} else {
				journalOK(t, exclusive(path, nil, 0400))
			}
			if s, err := scanInterruptedJournal(j.data); s != nil || err != ErrRecoveryRequired {
				t.Fatal("orphan allowed recovery")
			}
			j.refuse(t)
		})
	}
}
