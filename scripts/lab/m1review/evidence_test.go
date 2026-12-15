package m1review

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func revocationEvidence(t *testing.T, recovery bool) Evidence {
	a, p, o := revocationFixture(t, "/var/lib/shapebox", recovery)
	boot := strings.ReplaceAll(o.Target.BootID, "-", "")
	var r Evidence
	r.Approval, r.Plan = a, p
	if recovery {
		r.Recovery = &o.WatchRecovery.Pins
	}
	meta := func(at time.Duration) Metadata {
		return Metadata{At: at, Target: o.Target, Marker: o.Watch.Marker, Recovery: o.WatchRecovery}
	}
	phase := func(reads []ShowRead, at, pid int) Phase {
		raw := fmt.Sprintf(`{"_BOOT_ID":"%s","__MONOTONIC_TIMESTAMP":"%d500000","_SYSTEMD_UNIT":"shapebox-node.service","_PID":"%d","MESSAGE":"node revoked by control plane; stopping"}
{"_BOOT_ID":"%s","__MONOTONIC_TIMESTAMP":"%d000000","_PID":"1","_SYSTEMD_UNIT":"init.scope","UNIT":"shapebox-node.service","MESSAGE":"shapebox-node.service: Main process exited, code=exited, status=77/NOPERMISSION"}
`, boot, at-1, pid, boot, at)
		return Phase{PollStream: PollStream{BootID: o.Target.BootID, Reads: reads}, Journal: []byte(raw), After: meta(time.Duration(at+31) * time.Second)}
	}
	// Exit at 2 s, finish watching at 32 s, leave 120 s for the two
	// controller reads before starting the second poll stream at 152 s.
	start := historyFixture()[2:]
	start[0].Raw = strings.NewReplacer("100000000", "500000", "120000000", "2000000").Replace(start[0].Raw)
	r.Start = phase(start, 163, 104)
	r.Before = meta(152500 * time.Millisecond)
	r.Helper = ShowRead{Raw: strings.NewReplacer("shapebox-node", "shapebox-helper", "153000000", "91000000", "=104", "=105").Replace(start[1].Raw), At: 152400 * time.Millisecond}
	r.StartAttempts = 1
	watch := []ShowRead{{Raw: strings.NewReplacer("153000000", "500000", "=104", "=100").Replace(start[1].Raw), At: time.Second}}
	for i := 2; i <= 32; i++ {
		watch = append(watch, ShowRead{Raw: start[0].Raw, At: time.Duration(i) * time.Second})
	}
	r.Watch = phase(watch, 2, 100)
	return r
}

func TestRevocationEvidence(t *testing.T) {
	encode := func(r Evidence) []byte {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, recovery := range []bool{false, true} {
		r := revocationEvidence(t, recovery)
		raw := encode(r)
		if !ReviewEvidence(bytes.NewReader(raw)) {
			t.Fatalf("refused complete recovery=%v", recovery)
		}
		for _, bad := range [][]byte{
			bytes.Replace(raw, []byte(`"StartRC":0,`), nil, 1),
			bytes.Replace(raw, []byte(`"StartRC":0`), []byte(`"StartRC":0,"StartRC":0`), 1),
			bytes.Replace(raw, []byte(`"JournalRC":0`), []byte(`"JournalRC":null`), 1),
			bytes.Replace(raw, []byte(`"At":`), []byte(`"at":`), 1),
			append(bytes.Clone(raw), raw...),
		} {
			if ReviewEvidence(bytes.NewReader(bad)) {
				t.Fatal("accepted malformed evidence")
			}
		}
	}
	if ReviewEvidence(iotest.ErrReader(fmt.Errorf("unavailable"))) {
		t.Fatal("read error accepted")
	}
	for name, change := range map[string]func(*Evidence){
		"wrong journal process": func(r *Evidence) {
			r.Start.Journal = bytes.Replace(r.Start.Journal, []byte(`"_PID":"104"`), []byte(`"_PID":"100"`), 1)
		},
		"stale journal": func(r *Evidence) {
			r.Start.Journal = bytes.Replace(r.Start.Journal, []byte("162500000"), []byte("152500000"), 1)
		},
		"helper after marker": func(r *Evidence) { r.Helper.At = r.Before.At + 1 },
		"restarted helper":    func(r *Evidence) { r.Helper.Raw = strings.Replace(r.Helper.Raw, "NRestarts=0", "NRestarts=1", 1) },
		"second attempt":      func(r *Evidence) { r.StartAttempts++ },
		"failed command":      func(r *Evidence) { r.StartRC = 1 },
		"wrong boot":          func(r *Evidence) { r.Start.BootID = r.Plan.Snapshot.FilesystemUUID },
		"failed journal":      func(r *Evidence) { r.Watch.JournalRC = 1 },
		"missing journal":     func(r *Evidence) { r.Start.Journal = nil },
		"short settlement":    func(r *Evidence) { r.Start.Reads = r.Start.Reads[:30] },
		"early marker":        func(r *Evidence) { r.Start.After.At = r.Before.At },
		"short controller window": func(r *Evidence) {
			earlier := r.Start.Reads[0]
			earlier.At -= 250 * time.Millisecond
			r.Start.Reads = append([]ShowRead{earlier}, r.Start.Reads...)
		},
		"overlap":        func(r *Evidence) { r.Watch.After.At = r.Before.At },
		"early helper":   func(r *Evidence) { r.Helper.At -= time.Second },
		"late marker":    func(r *Evidence) { r.Before.At = 153 * time.Second },
		"helper stopped": func(r *Evidence) { r.Helper.RC = 1 },
		"other target":   func(r *Evidence) { r.Watch.After.Target.DataDevice++ },
		"marker drift":   func(r *Evidence) { r.Start.After.Marker.Inode++ },
		"recovery drift": func(r *Evidence) { r.Before.Recovery.WorkspaceInode++ },
		"prior PID reused": func(r *Evidence) {
			r.Start.Reads[0].Raw = strings.Replace(r.Start.Reads[0].Raw, "500000", "510000", 1)
		},
		"collected prior revived": func(r *Evidence) { r.Watch.Reads[len(r.Watch.Reads)-1].Raw = collectedShow() },
	} {
		t.Run(name, func(t *testing.T) {
			r := revocationEvidence(t, true)
			change(&r)
			if ReviewEvidence(bytes.NewReader(encode(r))) {
				t.Fatal("inconsistent evidence accepted")
			}
		})
	}
}

func TestEvidenceCommand(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "review")
	if out, err := exec.Command("go", "build", "-o", binary, "../m1-revocation-review").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	r := revocationEvidence(t, true)
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"valid", nil, true}, {"arguments", []string{"unexpected"}, false}, {"failed", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "failed" {
				r.Start.Journal = []byte("private fixture")
			}
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(binary, tc.args...)
			cmd.Stdin = bytes.NewReader(raw)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want || string(out) != fmt.Sprintf(`{"scope":"r4_observation","passed":%t}`+"\n", tc.want) {
				t.Fatal("unexpected output or exit status")
			}
		})
	}
}
