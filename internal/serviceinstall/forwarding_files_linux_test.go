//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForwardingDrainGuestFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, change := range []string{"valid_put_captured_clock_skew", "valid_get", "guest_clock_ahead", "zero_put", "expired", "expired_with_result", "missing_result", "orphan_result", "wrong_file", "wrong_hash", "wrong_start", "missing_stop", "unclean_stop", "host_before_start", "host_after_stop", "guest_time_reversed", "bad_content", "bad_size", "empty_bad_hash", "unknown_result", "rejected_result", "expired_wrong_hash", "expired_wrong_time", "expired_future", "expired_payload", "expired_bad_result", "symlink", "hardlink", "public_file", "foreign_owner", "unknown_field", "unknown_file", "nested_directory", "too_many"} {
		t.Run(change, func(t *testing.T) {
			dir, e := os.MkdirTemp("/run", "agents-cloud-file-drain-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(dir)
			owner := filepath.Join(dir, "fleet", strings.Repeat("a", 32))
			files := filepath.Join(owner, "guest-files")
			persistent := filepath.Join(owner, "persistent")
			for _, p := range []string{files, persistent} {
				if e = os.MkdirAll(p, 0700); e != nil {
					t.Fatal(e)
				}
			}
			id, start, sha := strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 64)
			// Mirrors the actual evidence's guest timestamp preceding the host intent.
			host := time.Now().UTC().Add(-time.Minute)
			began := host.Add(-2 * time.Minute)
			ended := host.Add(30 * time.Second)
			intent := forwardingFileIntent{1, id, sha, start, host, host.Add(time.Hour)}
			stopped := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: start, CommandSHA256: sha, ProfileSHA256: sha, State: "stopped", StartedAt: began, StoppedAt: &ended, Evidence: hostruntime.Evidence{CleanupVerified: true}}
			content := []byte("non-secret fixture payload")
			result := guestfile.Result{Version: 1, FileID: id, CommandSHA256: sha, Status: "completed", Size: len(content), ContentSHA256: guestfile.ContentHash(content), StartedAt: host.Add(-350 * time.Millisecond), CompletedAt: host.Add(-347 * time.Millisecond)}
			if strings.HasPrefix(change, "expired") {
				intent.StartedAt = host.Add(-2 * time.Hour)
				intent.RetainUntil = host.Add(-time.Hour)
				stopped.StartedAt = host.Add(-3 * time.Hour)
			}
			tombstone := guestfile.Result{Version: 1, FileID: id, CommandSHA256: sha, Status: "rejected", ErrorCode: "result_expired", StartedAt: intent.StartedAt, CompletedAt: intent.RetainUntil}
			switch change {
			case "valid_get":
				result.Data = content
			case "guest_clock_ahead":
				result.StartedAt = ended.Add(time.Hour)
				result.CompletedAt = result.StartedAt.Add(time.Second)
			case "zero_put":
				result.Size = 0
				result.ContentSHA256 = guestfile.ContentHash(nil)
			case "wrong_file":
				result.FileID = strings.Repeat("e", 32)
			case "wrong_hash":
				result.CommandSHA256 = strings.Repeat("e", 64)
			case "wrong_start":
				intent.StartOperationID = strings.Repeat("e", 32)
			case "unclean_stop":
				stopped.Evidence.CleanupVerified = false
			case "host_before_start":
				intent.StartedAt = began.Add(-time.Second)
			case "host_after_stop":
				intent.StartedAt = ended.Add(time.Second)
			case "guest_time_reversed":
				result.CompletedAt = result.StartedAt.Add(-time.Second)
			case "bad_content":
				result.Data = content
				result.ContentSHA256 = strings.Repeat("e", 64)
			case "bad_size":
				result.Size = guestfile.MaxFileBytes + 1
			case "empty_bad_hash":
				result.Size = 0
			case "unknown_result":
				result.Status = "unknown"
				result.ErrorCode = "transport_lost"
			case "rejected_result":
				result.Status = "rejected"
				result.ErrorCode = "not_found"
			case "expired_wrong_hash":
				tombstone.CommandSHA256 = strings.Repeat("e", 64)
			case "expired_wrong_time":
				tombstone.CompletedAt = tombstone.CompletedAt.Add(time.Second)
			case "expired_future":
				intent.RetainUntil = host.Add(2 * time.Hour)
				tombstone.CompletedAt = intent.RetainUntil
			case "expired_payload":
				tombstone.Data = []byte{1}
			case "expired_bad_result":
				result.CommandSHA256 = strings.Repeat("e", 64)
			}
			write := func(path string, value any) {
				t.Helper()
				raw, e := json.Marshal(value)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			intentPath := filepath.Join(files, id+".intent.json")
			resultPath := filepath.Join(files, id+".result.json")
			if change != "orphan_result" {
				write(intentPath, intent)
			}
			if change != "missing_result" && (!strings.HasPrefix(change, "expired") || change == "expired_with_result" || change == "expired_bad_result") {
				write(resultPath, result)
			}
			if strings.HasPrefix(change, "expired") {
				write(filepath.Join(files, id+".expired.json"), tombstone)
			}
			if change != "missing_stop" {
				write(filepath.Join(persistent, start+".stopped.json"), stopped)
			}
			switch change {
			case "symlink":
				os.Remove(resultPath)
				if e = os.Symlink(intentPath, resultPath); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e = os.Link(resultPath, filepath.Join(dir, "linked-result")); e != nil {
					t.Fatal(e)
				}
			case "public_file":
				if e = os.Chmod(resultPath, 0644); e != nil {
					t.Fatal(e)
				}
			case "foreign_owner":
				if e = os.Chown(resultPath, 65534, 65534); e != nil {
					t.Fatal(e)
				}
			case "unknown_field":
				raw, _ := json.Marshal(result)
				raw = append(raw[:len(raw)-1], []byte(`,"unknown":true}`)...)
				if e = os.WriteFile(resultPath, raw, 0600); e != nil {
					t.Fatal(e)
				}
			case "unknown_file":
				write(filepath.Join(files, "unrelated.json"), map[string]int{"version": 1})
			case "nested_directory":
				if e = os.Mkdir(filepath.Join(files, "nested"), 0700); e != nil {
					t.Fatal(e)
				}
			case "too_many":
				for i := 0; i < 3073; i++ {
					if e = os.WriteFile(filepath.Join(files, strings.Repeat("f", 32)+"."+time.Unix(int64(i), 0).Format("150405")+".json"), []byte(`{}`), 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			e = drainedWorkspace(context.Background(), dir)
			want := change == "valid_put_captured_clock_skew" || change == "valid_get" || change == "guest_clock_ahead" || change == "zero_put" || change == "expired" || change == "expired_with_result"
			if (e == nil) != want {
				t.Fatalf("accepted=%v want=%v error=%v", e == nil, want, e)
			}
		})
	}
}
