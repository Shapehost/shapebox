//go:build integration

package nodeteardown

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// TestJointInstallBootstrap persists the cold installation before the SQL
// supervisor redeems the ticket. Both reviewers must reopen this installation.
func TestJointInstallBootstrap(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" || os.Getenv("SHAPEBOX_TEST_JOINT_PHASE") != "bootstrap" {
		t.Skip("requires isolated paired installation bootstrap")
	}
	requireRoot(t)
	path := jointInstallPath(t, os.Getenv("SHAPEBOX_TEST_JOINT_DIR"))
	var input struct {
		Request                    hostruntime.RecoveryInventoryRequest
		Public, Challenge, Receipt string
	}
	if err := json.Unmarshal([]byte(os.Getenv("SHAPEBOX_TEST_JOINT_LOCAL")), &input); err != nil {
		t.Fatal(err)
	}
	q := input.Request
	data := q.Root.AllowedParent.Path
	if q.NodeID == "" || input.Public == "" || input.Challenge != "" || input.Receipt != "" ||
		q.FleetProfile.Workspace != data+"/runtime" || os.Getenv("SHAPEBOX_TEST_JOINT_ENROLLED") != "" {
		t.Fatal("unexpected pre-enrollment inputs")
	}
	scanner := bufio.NewScanner(os.Stdin)
	send := func(v any) {
		t.Helper()
		if _, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v)); err != nil {
			t.Fatal(err)
		}
	}
	receive := func(v any) {
		t.Helper()
		if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), v) != nil {
			t.Fatal("missing or malformed enrollment response", scanner.Err())
		}
	}
	// Request the public CA only after the parent has handed stdin to us.
	send(q.NodeID)
	var ca []byte
	receive(&ca)
	if _, err := nodepki.ParseCA(ca); err != nil {
		t.Fatal("invalid node issuer")
	}
	server := startJointEnrollment(t)
	f := completeComposedInstall(t, q, input.Public, false, func(f *fixture) { server.configure(t, f, q.NodeID, ca) })
	raw := jointInstallBytes(t, f.ip)
	if err := WritePlanFile(path, raw, ForbiddenOutputRoots(data)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	_, baseline := jointOriginalInstallation(t, ctx, f, q.NodeID, raw, path)
	send(baseline)
	server.enroll(t, ctx, f, q.NodeID, ca, func(csr []byte) jointtest.Issued {
		send(csr)
		var issued jointtest.Issued
		receive(&issued)
		return issued
	})
	send(jointClientPin(t, ctx, f, q.NodeID))
}

// The reserved ID names the intended enrollment. Observe the original
// completion and exact plan bytes under DATA lock before reporting them.
func jointOriginalInstallation(t *testing.T, ctx context.Context, f *fixture, node string, raw []byte, path string) (installationObservation, teardownproof.Installation) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	layout := serviceinstall.TeardownLayoutOf(f.ip)
	lock, err := f.env.Lock(layout.DataDir)
	must(err)
	defer func() { must(lock.Close()) }()
	if path != "" {
		stored, err := ReadProtectedFile(path, maxConfigFile)
		must(err)
		if !bytes.Equal(stored, raw) {
			t.Fatal("changed original installation file")
		}
	}
	ip, err := serviceinstall.ParsePlan(raw)
	must(err)
	if ip.Digest != f.ip.Digest {
		t.Fatal("unexpected original plan digest")
	}
	fs, err := openFS(f.env.Root, f.env.RootUID)
	must(err)
	defer fs.close()
	p := planner{ctx: ctx, env: f.env, fs: fs, ip: ip, layout: layout, objects: map[string]Object{}}
	p.env.heldData = lock.(*os.File)
	st, uuid, err := observeData(f.env, fs, layout.DataDir)
	must(err)
	facts, err := f.env.Facts(ctx, ip)
	must(err)
	host := Host{
		MachineIDHash: facts.MachineIDHash, BootID: facts.BootID, Hostname: facts.Hostname,
		DataDir: layout.DataDir, DataDevice: uint64(st.Dev), DataInode: st.Ino,
		MountID: facts.MountID, FilesystemUUID: uuid,
	}
	data, ok := originalDataDigest(ip, host)
	if !ok || !p.installationLockMatches(host) {
		t.Fatal("invalid original DATA identity")
	}
	journal, err := p.readJournal()
	must(err)
	if journal.Shape != ShapeComplete || !p.installationLockMatches(host) {
		t.Fatal("invalid original completion")
	}
	journal.InstallPlanFileSHA256 = FileSHA256(raw)
	expected := installationObservation{NodeID: node, Journal: journal, DataIdentity: data}
	baseline := teardownproof.Installation{
		NodeID: expected.NodeID, PlanDigest: expected.Journal.PlanDigest, PlanFile: expected.Journal.InstallPlanFileSHA256,
		Intent: expected.Journal.IntentSHA256, Complete: expected.Journal.CompleteSHA256, DataIdentity: expected.DataIdentity,
	}
	return expected, baseline
}
