//go:build integration && linux

package machines

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const (
	assignmentIssuerUID  uint32 = 61001
	assignmentWitnessUID uint32 = 61002
	assignmentCustodyUID uint32 = 61003
)

func assignmentRoleCommand(t *testing.T, ctx context.Context, uid uint32, dir, test string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+regexp.QuoteMeta(test)+"$")
	cmd.Dir = dir
	cmd.Env = []string{"SHAPEBOX_TEST_ASSIGNMENT_UID=" + strconv.FormatUint(uint64(uid), 10), "GORACE=atexit_sleep_ms=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}},
	}
	return cmd
}

func TestAssignmentRoleChild(t *testing.T) {
	stage := os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_ROLE")
	if stage != "predecessor" && stage != "successor" {
		t.Skip("requires isolated assignment roles")
	}
	want, err := strconv.ParseUint(os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_UID"), 10, 32)
	if err != nil || os.Getuid() != int(want) || os.Geteuid() != int(want) ||
		os.Getgid() != int(want) || os.Getegid() != int(want) {
		t.Fatal("wrong assignment credentials")
	}
	if groups, err := os.Getgroups(); err != nil || len(groups) != 0 {
		t.Fatal("unexpected supplemental groups", groups, err)
	}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "SHAPEBOX_TEST_ASSIGNMENT_ROLE", "SHAPEBOX_TEST_ASSIGNMENT_UID", "GORACE":
		default:
			t.Fatal("unexpected inherited environment variable", name)
		}
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
		if !strings.Contains(string(status), "\n"+label+"\t0000000000000000\n") {
			t.Fatal("missing or nonzero capability set", label)
		}
	}

	uid := uint32(want)
	own := map[uint32]string{assignmentIssuerUID: "issuer", assignmentWitnessUID: "witness", assignmentCustodyUID: "custody"}[uid]
	if own == "" {
		t.Fatal("unknown role")
	}
	if entries, err := os.ReadDir(own); err != nil || len(entries) == 0 {
		t.Fatal("cannot read own private directory", own, err)
	}
	files := map[string]uint32{
		"issuer/request":         assignmentIssuerUID,
		"witness/seed":           assignmentWitnessUID,
		"witness/replay/witness": assignmentWitnessUID,
		"custody/predecessor":    assignmentCustodyUID,
		"witness/phase/snapshot": assignmentWitnessUID,
		"witness/phase/pins":     assignmentWitnessUID,
	}
	if stage == "successor" {
		files["custody/successor"] = assignmentCustodyUID
		files["witness/successor/snapshot"] = assignmentWitnessUID
		files["witness/successor/pins"] = assignmentWitnessUID
	}
	for path, owner := range files {
		if owner == uid {
			// Confirm that the object exists without reading secret bytes.
			f, err := os.Open(path)
			if err != nil || f.Close() != nil {
				t.Fatal("cannot open own evidence", path, err)
			}
			continue
		}
		for _, flag := range []int{os.O_RDONLY, os.O_WRONLY} {
			f, err := os.OpenFile(path, flag, 0)
			if f != nil {
				f.Close()
			}
			if !errors.Is(err, syscall.EACCES) {
				t.Fatal("expected permission denial", path, flag, err)
			}
		}
	}
}
