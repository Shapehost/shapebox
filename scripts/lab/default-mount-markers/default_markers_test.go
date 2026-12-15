package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeteardown"
)

var pin = strings.Repeat("b", 64)

func synthetic(t *testing.T) probes {
	return probes{
		observe: func(_ context.Context, cfg installer.Config) (installer.Snapshot, error) {
			if cfg.DataDir != "/var/lib/shapebox" || len(cfg.Artifacts) != 1 || cfg.Artifacts[0] != (installer.Artifact{Kind: "node-agent", Path: "/opt/shapebox-input/node-agent", SHA256: pin}) {
				t.Fatal("wrong preflight inputs")
			}
			return installer.Snapshot{Status: "PreflightPassed", Architecture: "amd64", Filesystem: "xfs", DataDir: cfg.DataDir,
				MachineIDHash: strings.Repeat("a", 64), BootID: "11111111-2222-3333-4444-555555555555",
				FilesystemUUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", MountID: "74", DataDevice: 2049, DataInode: 128,
				Artifacts: []installer.ArtifactObservation{{Kind: "node-agent", Path: staged, SHA256: pin, SizeBytes: 8}}}, nil
		},
		lstat: func(path string) (os.FileInfo, error) {
			if path != "/var/lib/agents-cloud" {
				t.Fatal("wrong legacy path")
			}
			return nil, &os.PathError{Op: "lstat", Path: path, Err: syscall.ENOENT}
		},
		markers: func(path string) (nodeteardown.RetainedMarkers, error) {
			if path != "/var/lib/shapebox" {
				t.Fatal("wrong scan path")
			}
			return nodeteardown.RetainedMarkers{}, nil
		},
	}
}

func refused(t *testing.T, args []string, uid int, p probes) {
	t.Helper()
	var b bytes.Buffer
	if rc := collect(args, uid, &b, p); rc != 2 || b.Len() != 0 {
		t.Fatalf("unexpected rc=%d output=%q", rc, b.String())
	}
}

func TestRefusals(t *testing.T) {
	for _, args := range [][]string{nil, {""}, {strings.ToUpper(pin)}, {pin[:63]}, {pin, "extra"}} {
		refused(t, args, 0, probes{})
	}
	refused(t, []string{pin}, 1000, probes{})
	p := synthetic(t)
	p.markers = func(string) (nodeteardown.RetainedMarkers, error) { return nodeteardown.RetainedMarkers{}, syscall.EIO }
	refused(t, []string{pin}, 0, p)
	p = synthetic(t)
	p.observe = func(context.Context, installer.Config) (installer.Snapshot, error) {
		return installer.Snapshot{}, syscall.EIO
	}
	p.markers = nil
	refused(t, []string{pin}, 0, p)
}

func TestLegacyRefusalBeforeAndAfter(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "dangling")
	if err := os.Symlink("missing", link); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{1, 2} {
		for _, path := range []string{dir, link, "denied"} {
			p := synthetic(t)
			lookup := p.lstat
			calls := 0
			p.lstat = func(name string) (os.FileInfo, error) {
				calls++
				if calls != at {
					return lookup(name)
				}
				if path == "denied" {
					return nil, syscall.EACCES
				}
				return os.Lstat(path)
			}
			refused(t, []string{pin}, 0, p)
		}
	}
}

func TestChangedOrInvalidSnapshots(t *testing.T) {
	for name, change := range map[string]func(*installer.Snapshot){
		"machine":    func(s *installer.Snapshot) { s.MachineIDHash = pin },
		"boot":       func(s *installer.Snapshot) { s.BootID = s.FilesystemUUID },
		"filesystem": func(s *installer.Snapshot) { s.FilesystemUUID = s.BootID },
		"mount":      func(s *installer.Snapshot) { s.MountID = "75" },
		"device":     func(s *installer.Snapshot) { s.DataDevice++ },
		"inode":      func(s *installer.Snapshot) { s.DataInode++ },
		"digest":     func(s *installer.Snapshot) { s.Artifacts[0].SHA256 = s.MachineIDHash },
		"blocked":    func(s *installer.Snapshot) { s.Status = "Blocked" },
		"legacy":     func(s *installer.Snapshot) { s.DataDir = legacy },
		"zero":       func(s *installer.Snapshot) { s.BootID = zeroUUID },
		"missing":    func(s *installer.Snapshot) { s.Artifacts = nil },
		"invalid":    func(s *installer.Snapshot) { s.MountID = "074" },
	} {
		t.Run(name, func(t *testing.T) {
			p := synthetic(t)
			observe := p.observe
			calls := 0
			p.observe = func(ctx context.Context, c installer.Config) (installer.Snapshot, error) {
				s, err := observe(ctx, c)
				calls++
				if calls == 2 {
					change(&s)
				}
				return s, err
			}
			refused(t, []string{pin}, 0, p)
		})
	}
}

func TestMarkerProtocol(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	const script = `
import sys, json
from pathlib import Path
sys.path.insert(0,str(Path.cwd().parent))
from test_release_n_reinstall_preflight import DefaultMountTests
case=DefaultMountTests()
case.setUp()
try:
    rc, system, data, journal = map(int,sys.argv[1:])
    obs=case.observation(rc=rc,system=system,data=data,journal=bool(journal))
    markers=json.load(sys.stdin)
    if markers != obs['teardown']['markers']:
        raise AssertionError('wire mismatch')
    obs['teardown']['markers']=markers
    result=case.review(obs)
    if result['applicable'] or bool(result['blockers'])!=bool(rc):
        raise AssertionError(result)
finally:
    case.doCleanups()
`
	for _, counts := range []nodeteardown.RetainedMarkers{{}, {SystemAnchors: 24, DataAnchors: 8}, {Journal: true}} {
		p := synthetic(t)
		scan := p.markers
		p.markers = func(dir string) (nodeteardown.RetainedMarkers, error) { _, err := scan(dir); return counts, err }
		var out bytes.Buffer
		rc := collect([]string{pin}, 0, &out, p)
		want, journal := 0, 0
		if counts != (nodeteardown.RetainedMarkers{}) {
			want = 1
		}
		if counts.Journal {
			journal = 1
		}
		if rc != want {
			t.Fatalf("rc=%d want %d", rc, want)
		}
		cmd := exec.Command(python, "-IB", "-c", script, strconv.Itoa(rc), strconv.Itoa(counts.SystemAnchors), strconv.Itoa(counts.DataAnchors), strconv.Itoa(journal))
		cmd.Stdin = &out
		if log, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("review: %v\n%s", err, log)
		}
	}
}
