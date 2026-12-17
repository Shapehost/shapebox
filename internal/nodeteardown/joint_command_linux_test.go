//go:build integration

package nodeteardown

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// The command inbox belongs to a private copy of the enrolled client.
// Keep the original installation pinned through delivery and restart.
func TestJointCommand(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Getenv("SHAPEBOX_TEST_JOINT_PHASE") != "command" {
		t.Skip("requires isolated paired command delivery")
	}
	requireRoot(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var input struct {
		Request                    hostruntime.RecoveryInventoryRequest
		Public, Challenge, Receipt string
	}
	must(json.Unmarshal([]byte(os.Getenv("SHAPEBOX_TEST_JOINT_LOCAL")), &input))
	q := input.Request
	if q.NodeID == "" || len(q.Owners) != 0 || q.FleetProfile.Workspace != q.Root.AllowedParent.Path+"/runtime" {
		t.Fatal("unexpected pre-command inventory")
	}
	f := jointInstall(t, q, input.Public, false, os.Getenv("SHAPEBOX_TEST_JOINT_DIR"), "command")
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	layout := serviceinstall.TeardownLayoutOf(f.ip)
	lock, err := f.env.Lock(layout.DataDir)
	must(err)
	defer func() { must(lock.Close()) }()
	fs, err := openFS(f.env.Root, f.env.RootUID)
	must(err)
	defer fs.close()
	fs.owned = map[string]uint32{layout.State: serviceinstall.UID}
	p := planner{ctx: ctx, ip: f.ip, fs: fs, env: f.env, layout: layout}
	p.env.heldData = lock.(*os.File)
	s := f.ip.Snapshot
	host := Host{DataDir: s.DataDir, DataDevice: s.DataDevice, DataInode: s.DataInode, MountID: s.MountID}
	workspace, err := os.Open(q.FleetProfile.Workspace)
	must(err)
	defer workspace.Close()
	generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
	if err != nil || generation != q.OldGeneration.SHA256() {
		t.Fatal("command requires the accepted qualification", err)
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(nil, 1<<20)
	var done jointtest.CommandRequest
	must(p.withInitialClient(ctx, host, q.NodeID, func(expected initialClientPin, current func() bool) error {
		cfg := jointCommandConfig(t, ctx, &p, host, jointtest.ClientPin(expected))
		receive := func(v any) {
			t.Helper()
			if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), v) != nil {
				t.Fatal("missing or malformed command response", scanner.Err())
			}
			if !current() {
				t.Fatal("original client changed during command response")
			}
		}
		send := func(v any) {
			t.Helper()
			if !current() {
				t.Fatal("original client changed before command request")
			}
			_, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v))
			must(err)
		}
		done = runJointCommands(t, ctx, cfg, jointtest.ClientPin(expected), send, receive)
		after, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
		if err != nil || after != generation {
			t.Fatal("qualification changed during command delivery", err)
		}
		return nil
	}))
	// Release the supervisor only after the final locked identity check.
	_, err = fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, done))
	must(err)
}

func jointCommandConfig(t *testing.T, ctx context.Context, p *planner, host Host, pin jointtest.ClientPin) nodeclient.Config {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const root = serviceinstall.TeardownConfigRoot
	cfg, err := nodeclient.LoadConfig(root + "/node.json")
	must(err)
	dir := t.TempDir()
	copyCA := func(name, want string) (string, []byte) {
		t.Helper()
		raw, err := ReadProtectedFile(filepath.Join(root, name), maxConfigFile)
		if err != nil || sum(raw) != want {
			t.Fatal("unexpected command trust root", err)
		}
		path := filepath.Join(dir, name)
		must(os.WriteFile(path, raw, 0600))
		return path, raw
	}
	cfg.ServerCAFile, _ = copyCA("server-ca.pem", p.ip.ServerCA.SHA256)
	nodeCA, ca := copyCA("node-ca.pem", p.ip.NodeCA.SHA256)
	cfg.NodeCAFile = nodeCA
	cfg.StateDirectory = filepath.Join(dir, "state")
	cfg.TicketFile = filepath.Join(dir, "absent")
	must(os.Mkdir(cfg.StateDirectory, 0700))

	identity, err := pinServiceIdentity(ctx, p.fs, p.layout, host)
	must(err)
	defer identity.close()
	raw, err := identity.contents(ctx)
	must(err)
	defer clear(raw)
	if got, ok := jointIdentityPin(raw, ca, cfg.ExpectedNodeID, cfg.ServerURL, p.ip.ServerCA.SHA256); !ok || got != pin {
		t.Fatal("unexpected command client")
	}
	path := filepath.Join(cfg.StateDirectory, "identity.json")
	must(os.WriteFile(path, raw, 0600))
	copied, err := os.ReadFile(path)
	must(err)
	defer clear(copied)
	if !bytes.Equal(raw, copied) || !identity.matches(ctx) {
		t.Fatal("command client copy differs from original")
	}
	return cfg
}
