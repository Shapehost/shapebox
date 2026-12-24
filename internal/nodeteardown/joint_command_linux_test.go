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
	"golang.org/x/sys/unix"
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
	first := input.Challenge == ""
	if first != (input.Receipt == "") {
		t.Fatal("inconsistent challenge phase")
	}
	generation := q.OldGeneration.SHA256()
	if !first {
		accepted, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
		if err != nil || accepted != generation {
			t.Fatal("command requires the accepted qualification", err)
		}
	}
	// Reopen the supervisor pipe with independent flags. A stalled reply
	// must release DATA even if the supervisor keeps its writer open.
	replies, err := os.OpenFile("/proc/self/fd/0", os.O_RDONLY|unix.O_NONBLOCK, 0)
	must(err)
	defer replies.Close()
	must(replies.SetReadDeadline(time.Now().Add(39 * time.Second)))
	scanner := bufio.NewScanner(replies)
	scanner.Buffer(nil, 1<<20)
	var done jointtest.CommandRequest
	must(p.withInitialClient(ctx, host, q.NodeID, func(expected initialClientPin, current func() bool) error {
		cfg, dir := jointCommandConfig(t, ctx, &p, host, jointtest.ClientPin(expected), input.Challenge)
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

		hb := prepareJointHeartbeat(t, ctx, cfg, jointtest.ClientPin(expected), q, input.Public, input.Challenge, input.Receipt)
		done = runJointWorker(t, ctx, dir, cfg, jointtest.ClientPin(expected), hb, send, receive)
		if first {
			return nil
		}
		after, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, workspace, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
		if err != nil || after != generation {
			t.Fatal("qualification changed during command delivery", err)
		}
		return nil
	}))
	// Release the supervisor only after the final locked identity check.
	var result any = done
	if first {
		result = "issued"
	} else {
		t.Log("resumed client bound the original qualification provenance")
	}
	_, err = fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, result))
	must(err)
}

func jointServiceState(t *testing.T, data string) string {
	t.Helper()
	guardedComposedPaths(t, data)
	return data + "-qualified/service-agent"
}

func jointCommandConfig(t *testing.T, ctx context.Context, p *planner, host Host, pin jointtest.ClientPin, challenge string) (nodeclient.Config, *os.File) {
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
	// Only the worker gets this directory descriptor. Neither DATA nor
	// the private /var/lib mount becomes searchable by the service account.
	state := jointServiceState(t, host.DataDir)
	dir := filepath.Dir(state)
	if challenge == "" {
		must(os.Mkdir(dir, 0700))
		must(os.Chmod(dir, 0711))
	}
	fd, err := p.fs.openDir(dir)
	must(err)
	parent := os.NewFile(uintptr(fd), dir)
	t.Cleanup(func() { parent.Close() })
	var st unix.Stat_t
	must(unix.Fstat(fd, &st))
	if st.Mode != unix.S_IFDIR|0711 || st.Uid != 0 || st.Gid != 0 {
		t.Fatal("unexpected worker directory")
	}
	const child = "/proc/self/fd/3/"

	copyCA := func(name, want string) (string, []byte) {
		t.Helper()
		raw, err := ReadProtectedFile(filepath.Join(root, name), maxConfigFile)
		if err != nil || sum(raw) != want {
			t.Fatal("unexpected command trust root", err)
		}
		path := filepath.Join(dir, name)
		if challenge == "" {
			must(os.WriteFile(path, raw, 0600))
			must(os.Chmod(path, 0644))
		}
		got, err := ReadProtectedFile(path, maxConfigFile)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("worker CA mismatch", err)
		}
		return child + name, raw
	}
	cfg.ServerCAFile, _ = copyCA("server-ca.pem", p.ip.ServerCA.SHA256)
	nodeCA, ca := copyCA("node-ca.pem", p.ip.NodeCA.SHA256)
	cfg.NodeCAFile = nodeCA
	cfg.StateDirectory = child + "service-agent"
	cfg.TicketFile = child + "absent"
	if challenge != "" {
		raw := jointSavedIdentity(t, state)
		defer clear(raw)
		var pending struct {
			NodeID        string `json:"node_id"`
			Sequence      int64  `json:"sequence"`
			Qualification struct {
				Started   bool `json:"started"`
				Challenge struct {
					ID string `json:"id"`
				} `json:"challenge"`
				Receipt, Accepted json.RawMessage
			} `json:"qualification"`
		}
		must(json.Unmarshal(raw, &pending))
		q := pending.Qualification
		if pending.NodeID != pin.NodeID || pending.Sequence != 1 || !q.Started || q.Challenge.ID != challenge || len(q.Receipt) != 0 || len(q.Accepted) != 0 {
			t.Fatal("missing durable interrupted challenge")
		}
		return cfg, parent
	}
	must(os.Mkdir(state, 0700))

	identity, err := pinServiceIdentity(ctx, p.fs, p.layout, host)
	must(err)
	defer identity.close()
	raw, err := identity.contents(ctx)
	must(err)
	defer clear(raw)
	if got, ok := jointIdentityPin(raw, ca, cfg.ExpectedNodeID, cfg.ServerURL, p.ip.ServerCA.SHA256); !ok || got != pin {
		t.Fatal("unexpected command client")
	}
	path := filepath.Join(state, "identity.json")
	must(os.WriteFile(path, raw, 0600))
	must(os.Chown(path, int(serviceinstall.UID), int(serviceinstall.GID)))
	must(os.Chown(state, int(serviceinstall.UID), int(serviceinstall.GID)))
	copied := jointSavedIdentity(t, state)
	defer clear(copied)
	if !bytes.Equal(raw, copied) || !identity.matches(ctx) {
		t.Fatal("command client copy differs from original")
	}
	return cfg, parent
}
