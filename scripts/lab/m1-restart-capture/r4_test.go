package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

const nodeStopped = `Id=shapebox-node.service
LoadState=loaded
ActiveState=inactive
SubState=dead
MainPID=0
NRestarts=0
DropInPaths=
FragmentPath=/etc/systemd/system/shapebox-node.service
NeedDaemonReload=no
`

const helperRunning = `Id=shapebox-helper.service
LoadState=loaded
ActiveState=active
SubState=running
MainPID=42
ExecMainPID=42
NRestarts=0
Result=success
`

func TestStoppedFragment(t *testing.T) {
	if !stoppedNode(nodeStopped) || !stoppedNode(strings.NewReplacer("inactive", "failed", "dead", "failed").Replace(nodeStopped)) {
		t.Fatal("stopped state refused")
	}
	for old, bad := range map[string]string{
		"loaded": "masked", "inactive": "active", "dead": "auto-restart", "MainPID=0": "MainPID=10",
		"NRestarts=0": "NRestarts=1", "DropInPaths=": "DropInPaths=/etc/override.conf",
		"DropInPaths=\n": "Other=\n", "/etc/systemd/system": "/usr/lib/systemd/system",
		"Reload=no": "Reload=yes", "Id=": "Other=",
	} {
		if stoppedNode(strings.Replace(nodeStopped, old, bad, 1)) {
			t.Fatal("accepted", bad)
		}
	}
	for _, bad := range []string{"", strings.TrimSpace(nodeStopped), nodeStopped + "Id=shapebox-node.service\n", nodeStopped + "extra=1\n"} {
		if stoppedNode(bad) {
			t.Fatal("accepted malformed output")
		}
	}
}

func TestR4Metadata(t *testing.T) {
	const data = "/var/lib/shapebox"
	root := t.TempDir()
	write := func(name string, body []byte, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(root+name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(root+name, body, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(root+name, mode); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	o := observation{}
	o.target.AgentSHA256 = sum("agent")
	o.target.Binary = "/opt/shapebox-services/releases/" + o.target.AgentSHA256 + "/node-agent"
	o.recovery.StateInode, o.recovery.ParentInode, o.workspaceInode = 71, 72, 73
	write(o.target.Binary, []byte("agent"), 0555)
	write("/etc/systemd/system/"+r4Helper, []byte("helper unit"), 0644)
	write("/etc/systemd/system/"+r4Node, []byte("node unit"), 0644)
	write("/proc/42/other", []byte("agent"), 0555)
	if err := os.Symlink(root+o.target.Binary, root+"/proc/42/exe"); err != nil {
		t.Fatal(err)
	}
	config := nodeclient.Config{StateDirectory: bound, ExpectedNodeID: strings.Repeat("a", 32), ServerURL: "https://private.invalid"}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	const installed = "/etc/shapebox-services/node.json"
	write(installed, raw, 0600)
	const timed = helperRunning + "ExecMainCode=0\nExecMainStatus=0\nExecMainStartTimestampMonotonic=1000000\nExecMainExitTimestampMonotonic=0\n"
	const running = helperRunning + "InvocationID=01234567012345670123456701234567\nDropInPaths=\nFragmentPath=/etc/systemd/system/shapebox-helper.service\nNeedDaemonReload=no\n"
	for _, fault := range []string{"", "helper failed", "node failed", "timed failed", "helper drop-in", "wrong PID", "restarts", "binary digest", "binary inode", "clock", "helper clock", "marker", "config", "unit mode"} {
		t.Run(fault, func(t *testing.T) {
			input := o
			switch fault {
			case "binary digest":
				input.target.AgentSHA256 = sum("wrong")
			case "binary inode":
				input.target.Binary = "/proc/42/other"
			case "config":
				write(installed, append(bytes.Clone(raw), ' '), 0600)
				defer write(installed, raw, 0600)
			case "unit mode":
				write("/etc/systemd/system/"+r4Node, []byte("node unit"), 0666)
				defer write("/etc/systemd/system/"+r4Node, []byte("node unit"), 0644)
			}
			show := func(name, props string) ([]byte, error) {
				switch {
				case name == r4Node && props == stoppedProperties:
					if fault == "node failed" {
						return []byte(nodeStopped), refused
					}
					return []byte(nodeStopped), nil
				case name == r4Helper && props == m1review.RunningProperties:
					if fault == "helper failed" {
						return []byte(running), refused
					}
					if fault == "helper drop-in" {
						return []byte(strings.Replace(running, "DropInPaths=", "DropInPaths=/other", 1)), nil
					}
					return []byte(running), nil
				case name == r4Helper && props == m1review.ShowProperties:
					if fault == "timed failed" {
						return []byte(timed), refused
					}
					if fault == "wrong PID" {
						return []byte(strings.ReplaceAll(timed, "42", "43")), nil
					}
					if fault == "restarts" {
						return []byte(strings.Replace(timed, "NRestarts=0", "NRestarts=1", 1)), nil
					}
					return []byte(timed), nil
				default:
					t.Fatal("unexpected systemctl query")
				}
				return nil, refused
			}
			marked := false
			marker := func(path string, target m1review.Target) (m1review.Marker, error) {
				if path != data || target.NodeID != config.ExpectedNodeID || target.HostState != data+"/service-agent" {
					t.Fatal("marker target mismatch")
				}
				marked = true
				if fault == "marker" {
					return m1review.Marker{}, refused
				}
				return m1review.Marker{Inode: 50, NodeID: target.NodeID}, nil
			}
			now := func() time.Duration {
				if marked {
					if fault == "clock" {
						return time.Second
					}
					return 3 * time.Second
				}
				if fault == "helper clock" {
					return 0
				}
				return 2 * time.Second
			}
			got, err := r4Metadata(input, root, data, show, marker, now)
			if fault != "" {
				if err == nil || got != (r4Receipt{}) {
					t.Fatal("invalid observation accepted")
				}
				return
			}
			m := got.Metadata
			if err != nil || m.At != 3*time.Second || got.Helper.At != 2*time.Second || got.Helper.Raw != timed || got.Helper.RC != 0 ||
				m.Target.Node.SHA256 != sum("node unit") || m.Target.Helper.SHA256 != sum("helper unit") ||
				m.Recovery.Pins != o.recovery || m.Recovery.WorkspaceInode != 73 || m.Marker.Inode != 50 ||
				m.Target.NodeConfig != nodeConfig || m.Target.HelperConfig != helperConfig || m.Target.BoundState != bound {
				t.Fatal("incomplete R4 evidence")
			}
			body, err := json.Marshal(got)
			if err != nil || bytes.Contains(body, []byte("private.invalid")) {
				t.Fatal("unexpected configuration output")
			}
		})
	}
}
