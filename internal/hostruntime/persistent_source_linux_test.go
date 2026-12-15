//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestPersistentSourceBudget(t *testing.T) {
	p, _ := smokeSourcePair(t)
	for _, tc := range []struct {
		name               string
		elapsed, remaining time.Duration
	}{
		{"source cap", 0, 20 * time.Second},
		{"network budget spent", 15 * time.Second, 8 * time.Second},
		{"exit and teardown", 22 * time.Second, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stop, cancel := context.WithTimeout(t.Context(), persistentStopBudget)
				defer cancel()
				time.Sleep(tc.elapsed)
				check, finish := persistentSourceContext(stop)
				defer finish()
				start := time.Now()
				if err := verifyPersistentSources(stop, p); err != nil {
					t.Fatalf("valid sources rejected after %s of cleanup: %v", tc.elapsed, err)
				}
				<-check.Done()
				if elapsed := time.Since(start); elapsed != tc.remaining || check.Err() != context.DeadlineExceeded {
					t.Fatalf("source budget = %s (%v), want %s", elapsed, check.Err(), tc.remaining)
				}
				if err := verifyPersistentSources(check, p); err != ErrPersistentSourceTimeout {
					t.Fatalf("expired source check returned %v", err)
				}
			})
		})
	}
}

func TestPersistentSourceCancellation(t *testing.T) {
	p, _ := smokeSourcePair(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := verifyPersistentSources(ctx, p); err == nil || err.Error() != "persistent source image changed or verification failed" {
		t.Fatalf("canceled source check returned %v", err)
	}
}

func TestPersistentSourceFullReads(t *testing.T) {
	p, _ := smokeSourcePair(t)
	root, data := bytes.Repeat([]byte("r"), 300001), bytes.Repeat([]byte("d"), 200003)
	for artifact, raw := range map[*Artifact][]byte{&p.RootFS: root, &p.DataDisk: data} {
		if err := os.WriteFile(artifact.Path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		artifact.SHA256 = generationDigest(raw)
	}
	metrics := new(GenerationMetrics)
	for pass := 1; pass <= 2; pass++ {
		_, err := metrics.Measure(t.Context(), "stop", func(ctx context.Context) (GenerationObservation, error) {
			return GenerationObservation{}, verifyPersistentSources(ctx, p)
		})
		if err != nil {
			t.Fatal(err)
		}
		checks := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
		for role, size := range map[int]int{rootDiskRole: len(root), dataDiskRole: len(data)} {
			got := checks[role]
			if got.Count != uint64(pass) || got.Outcomes[0] != uint64(pass) || got.Bytes != uint64(size*pass) {
				t.Fatalf("pass %d role %d: incomplete source reads: %+v", pass, role, got)
			}
		}
	}
}

// Exercise the real post-exit path with only regular files in place of
// the two retained disks. Neither an earlier verification nor intact clones
// establish that the original images are still unchanged.
func TestPersistentSourceStopAfterExit(t *testing.T) {
	for _, change := range []string{"unchanged", "root", "data", "symlink", "missing"} {
		t.Run(change, func(t *testing.T) {
			p, _ := smokeSourcePair(t)
			if err := verifyPersistentSources(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			for _, name := range []string{"root.ext4", "data.ext4"} {
				if err := os.WriteFile(filepath.Join(work, name), []byte("guest writes"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "root", "data":
				path := p.RootFS.Path
				if change == "data" {
					path = p.DataDisk.Path
				}
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("edit"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				link := filepath.Join(work, "linked")
				if err := os.Symlink(p.RootFS.Path, link); err != nil {
					t.Fatal(err)
				}
				p.RootFS.Path = link
			case "missing":
				if err := os.Remove(p.DataDisk.Path); err != nil {
					t.Fatal(err)
				}
			}
			s := &persistentSession{p: p, work: work, jail: work, jailfd: -1, pidfd: -1, processExited: true, exitRequested: true,
				done: make(chan error), cg: filepath.Join(work, "absent-cgroup"), ns: filepath.Join(work, "absent-netns")}
			err := s.Stop()
			if change == "unchanged" {
				if err != nil || !s.stopped {
					t.Fatalf("valid stop: stopped=%t err=%v", s.stopped, err)
				}
				return
			}
			if err == nil || err.Error() != "persistent source image changed or verification failed" || s.stopped {
				t.Fatalf("invalid stop: stopped=%t err=%v", s.stopped, err)
			}
		})
	}
}
