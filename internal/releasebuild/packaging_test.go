package releasebuild

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestBuildRefusesMissingOrLinkedPackagedFile(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "linked-directory", "fifo", "empty", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			o, run := fixture(t)
			source := filepath.Join(o.Repository, filepath.FromSlash(packaged[0].Source))
			switch kind {
			case "missing":
				os.Remove(source)
			case "symlink":
				target := filepath.Join(filepath.Dir(o.Repository), "outside.service")
				os.WriteFile(target, []byte("[Service]\n"), 0600)
				os.Remove(source)
				os.Symlink(target, source)
			case "linked-directory":
				// A tracked directory symlink would pass a final-component check
				// while reading content from outside the reviewed tree.
				outside := filepath.Join(filepath.Dir(o.Repository), "outside-systemd")
				os.Mkdir(outside, 0700)
				os.WriteFile(filepath.Join(outside, filepath.Base(source)), []byte("[Service]\n"), 0600)
				os.RemoveAll(filepath.Dir(source))
				os.Symlink(outside, filepath.Dir(source))
			case "fifo":
				os.Remove(source)
				if e := syscall.Mkfifo(source, 0600); e != nil {
					t.Skip("mkfifo unavailable")
				}
			case "empty":
				os.WriteFile(source, nil, 0600)
			case "oversized":
				os.WriteFile(source, make([]byte, maxPackagedBytes+1), 0600)
			}
			if _, e := build(context.Background(), o, run); e == nil {
				t.Fatal("unsafe packaged file accepted")
			}
			if _, e := os.Lstat(o.OutputDir); e == nil {
				t.Fatal("failed build left output directory")
			}
		})
	}
}

// repoFile reads a tracked file of this repository relative to its root.
func repoFile(t *testing.T, path string) string {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}

// unitDirectives parses a systemd unit into section-qualified directive values.
func unitDirectives(t *testing.T, text string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	section := ""
	s := bufio.NewScanner(strings.NewReader(text))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		if strings.HasSuffix(line, "\\") {
			t.Fatalf("continuation lines are not allowed in the reviewed unit: %q", line)
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			t.Fatalf("malformed unit line %q", line)
		}
		out[section+"."+key] = append(out[section+"."+key], value)
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestShippedPackagedFilesExistAndAreBounded(t *testing.T) {
	for _, p := range packaged {
		st, e := os.Lstat(filepath.Join("..", "..", filepath.FromSlash(p.Source)))
		if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxPackagedBytes {
			t.Fatalf("packaged source %s is missing, linked or out of bounds", p.Source)
		}
	}
}

func TestShippedControlPlaneUnitIsHardened(t *testing.T) {
	d := unitDirectives(t, repoFile(t, "packaging/systemd/shapebox-control-plane.service"))
	exact := map[string]string{
		"Service.Type":                    "simple",
		"Service.User":                    "shapebox-cp",
		"Service.Group":                   "shapebox-cp",
		"Service.UMask":                   "0077",
		"Service.NoNewPrivileges":         "yes",
		"Service.CapabilityBoundingSet":   "",
		"Service.AmbientCapabilities":     "",
		"Service.RestrictSUIDSGID":        "yes",
		"Service.ProtectSystem":           "strict",
		"Service.ProtectHome":             "yes",
		"Service.PrivateTmp":              "yes",
		"Service.PrivateDevices":          "yes",
		"Service.ProtectKernelTunables":   "yes",
		"Service.ProtectKernelModules":    "yes",
		"Service.ProtectKernelLogs":       "yes",
		"Service.ProtectControlGroups":    "yes",
		"Service.ReadOnlyPaths":           "/run",
		"Service.ProtectClock":            "yes",
		"Service.ProtectHostname":         "yes",
		"Service.RestrictNamespaces":      "yes",
		"Service.RestrictRealtime":        "yes",
		"Service.LockPersonality":         "yes",
		"Service.MemoryDenyWriteExecute":  "yes",
		"Service.RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
		"Service.SystemCallArchitectures": "native",
		"Service.ReadWritePaths":          "",
		"Install.WantedBy":                "multi-user.target",
	}
	for key, want := range exact {
		got := d[key]
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want exactly %q", key, got, want)
		}
	}
	exec := d["Service.ExecStart"]
	if len(exec) != 1 {
		t.Fatalf("ExecStart = %q", exec)
	}
	fields := strings.Fields(exec[0])
	if len(fields) < 3 || fields[0] != "/opt/shapebox/bin/control-plane" || fields[1] != "--config" || fields[2] != "/etc/shapebox/control-plane.json" {
		t.Fatalf("unexpected ExecStart %q", exec[0])
	}
	// Each relay must be enabled exactly once, in any order.
	flags := fields[3:]
	slices.Sort(flags)
	wantFlags := []string{"--desktop-relay", "--file-stream-relay", "--terminal-relay"}
	if !slices.Equal(flags, wantFlags) {
		t.Fatalf("control-plane flags %q, want exactly %q", flags, wantFlags)
	}
	filters := strings.Join(d["Service.SystemCallFilter"], " ")
	if !strings.Contains(filters, "@system-service") || !strings.Contains(filters, "~@privileged") {
		t.Fatalf("system call filter %q", filters)
	}
	// Directives that would widen the sandbox or run with privilege must never appear.
	for _, forbidden := range []string{"Service.PermissionsStartOnly", "Service.ExecStartPre", "Service.ExecStartPost", "Service.ReadWriteDirectories", "Service.StateDirectory", "Service.LogsDirectory", "Service.RuntimeDirectory", "Service.CacheDirectory", "Service.ConfigurationDirectory", "Service.DynamicUser", "Service.Delegate", "Service.PrivateNetwork", "Service.Environment", "Service.EnvironmentFile"} {
		if _, ok := d[forbidden]; ok {
			t.Errorf("unreviewed directive %s", forbidden)
		}
	}
	if strings.Contains(strings.Join(exec, ""), "+") || strings.HasPrefix(exec[0], "!") || strings.HasPrefix(exec[0], "@") || strings.HasPrefix(exec[0], "-") {
		t.Fatal("ExecStart must not carry privilege or failure-ignoring prefixes")
	}
}

func TestShippedBackupSchedule(t *testing.T) {
	const base = "packaging/systemd/shapebox-control-plane-backup"
	exact := func(d map[string][]string, expected map[string]string) {
		t.Helper()
		for key, want := range expected {
			if got := d[key]; len(got) != 1 || got[0] != want {
				t.Errorf("%s = %q, want exactly %q", key, got, want)
			}
		}
	}

	// The daily schedule underlies the 26-hour backup alerts. Keep the
	// implicit same-name service target and reject any extra triggers.
	timer := unitDirectives(t, repoFile(t, base+".timer"))
	schedule := map[string]string{
		"Timer.OnCalendar":         "*-*-* 02:30:00 UTC",
		"Timer.RandomizedDelaySec": "30m",
		"Timer.Persistent":         "true",
		"Timer.AccuracySec":        "1m",
		"Install.WantedBy":         "timers.target",
	}
	exact(timer, schedule)
	for key := range timer {
		if _, ok := schedule[key]; !ok && (strings.HasPrefix(key, "Timer.") || strings.HasPrefix(key, "Install.")) {
			t.Errorf("unreviewed backup timer directive %s", key)
		}
	}

	service := unitDirectives(t, repoFile(t, base+".service"))
	exact(service, map[string]string{
		"Service.Type":            "oneshot",
		"Service.User":            "shapebox-cp",
		"Service.Group":           "shapebox-cp",
		"Service.ExecStart":       "/opt/shapebox/bin/control-plane-recovery scheduled-backup --schedule /etc/shapebox/backup.json",
		"Service.TimeoutStartSec": "2h",
	})
	for key := range service {
		if strings.HasPrefix(key, "Service.Exec") && key != "Service.ExecStart" {
			t.Errorf("unreviewed backup service command %s", key)
		}
	}
}

func TestShippedSysusersExampleUsesAbsoluteReleasePath(t *testing.T) {
	// systemd 255 searches sysusers.d for relative arguments, even with ./.
	var examples []string
	for _, line := range strings.Split(repoFile(t, "packaging/sysusers.d/shapebox-control-plane.conf"), "\n") {
		if command := strings.TrimSpace(strings.TrimPrefix(line, "#")); strings.HasPrefix(command, "systemd-sysusers ") {
			examples = append(examples, command)
		}
	}
	const want = "systemd-sysusers /ABSOLUTE/RELEASE/share/sysusers.d/shapebox-control-plane.conf"
	if len(examples) != 1 || examples[0] != want {
		t.Fatalf("sysusers examples %q, want %q", examples, want)
	}
}

func TestShippedSysusersMatchesUnitAccount(t *testing.T) {
	var lines []string
	for _, line := range strings.Split(repoFile(t, "packaging/sysusers.d/shapebox-control-plane.conf"), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("sysusers must create exactly one account: %q", lines)
	}
	want := `u shapebox-cp 61003 "Shapebox control plane" /nonexistent /usr/sbin/nologin`
	if lines[0] != want {
		t.Fatalf("sysusers line %q, want %q", lines[0], want)
	}
}
