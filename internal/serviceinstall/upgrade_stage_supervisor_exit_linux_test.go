package serviceinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// This subtest runs only after TestInstalledStageTransport has checked the
// disposable mounts, read-only root, test opt-in, boot and non-init PID.
const supervisorExitMode = "signed-stage-supervisor-exit"
const supervisorExitReady = "staged fixture writer reaped\n"

type supervisorExitBootstrap struct {
	Custodian []byte
	Admission string
	OwnerPin  string
}

// The harness pins ephemeral public leaves over private inherited pipes,
// separate from the TLS exchanges. Neither process exports a signing key.
func exitPeer(t *testing.T, raw []byte) (*x509.CertPool, [32]byte) {
	t.Helper()
	cert, err := x509.ParseCertificate(raw)
	journalOK(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, sha256.Sum256(raw)
}

func exitStream(t *testing.T, file *os.File) net.Conn {
	t.Helper()
	conn, err := net.FileConn(file)
	journalOK(t, file.Close())
	journalOK(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// The controller owns the issuer, inventory, release archives, custodian
// and a separate read-only TLS identity. Only the public fixture is shared
// with the supervisor. That process in turn launches the unchanged writer.
func checkStagedSupervisorExit(t *testing.T, boot, checked, mode string) {
	owned := mode != "signed_supervisor_exit"
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if args := flag.Args(); len(args) != 0 {
		if mode == "signed_owner_rollback" && len(args) == 3 && args[0] == restoreExitMode {
			runInterruptedRestore(t, ctx, args[1], args[2])
			t.Fatal("disposable writer returned")
		}
		if len(args) != 1 || args[0] != supervisorExitMode {
			t.Fatal("invalid supervisor fixture mode")
		}
		runExitingSupervisor(t, ctx, boot, checked, owned)
		t.Fatal("disposable supervisor returned")
	}
	fixture := "signed_staged"
	if mode == "signed_owner_rollback" || mode == "signed_owner_unverified" {
		fixture = mode
	}
	c, next, scope := prepareSignedBridge(t, ctx, boot, fixture)
	input := admissionInputFixture(t, scope, next.Plan)
	input.catalog, input.witness, input.prior, input.rows = c.s, c.w, c.prior, c.rows
	trust := input.trustDigest(c.f.e.Installed.NodeCA.SHA256)
	ticket := scope.admissionTicket(trust)
	if len(ticket) == 0 {
		t.Fatal("unbound original review")
	}
	var owner occupiedUpgradeReview
	var ownerPin, local string
	if owned {
		base := rootFixture(t)
		local = filepath.Join(base, "intent")
		journalOK(t, os.Mkdir(local, 0700))
		journalOK(t, os.Mkdir(filepath.Join(base, "owner"), 0700))
		root := ownerAttemptFixture(t, filepath.Join(base, "owner"))
		pin, err := pinUpgradeOwner(root)
		journalOK(t, err)
		owner = occupiedUpgradeReview{root: root, pin: pin, scope: scope, trust: trust,
			lost: make(chan struct{}), check: func(step context.Context) error { return step.Err() }}
		ownerPin = fixtureOwnerPin(t, pin)
	} else {
		local = t.TempDir()
	}
	remote := t.TempDir()
	journalOK(t, os.Chmod(local, 0700))
	journalOK(t, os.Chmod(remote, 0700))
	custodian, err := os.Open(remote)
	journalOK(t, err)
	defer custodian.Close()
	readerTLS, serverTLS := custodyTLSFixture(t)
	bootstrap := supervisorExitBootstrap{serverTLS.Certificates[0].Certificate[0], hash(ticket), ownerPin}
	waitForSupervisorExit(t, ctx, local, custodian, scope, bootstrap, serverTLS, readerTLS)

	// Open the archive and DATA after the supervisor is known dead.
	// Neither its stage observer nor its reserved time is available here.
	dir, err := os.Open(local)
	journalOK(t, err)
	defer dir.Close()
	reader := upgradeIntentArchive{dir: dir, pin: IntentPinClient{Node: scope.node, Plan: scope.reviewed}}
	clientPin := sha256.Sum256(readerTLS.Certificates[0].Certificate[0])
	serverPin := sha256.Sum256(bootstrap.Custodian)
	var sessions sync.WaitGroup
	defer sessions.Wait()
	reader.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		client, server := net.Pipe()
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			defer server.Close()
			stream, err := upgradegrant.OpenCustodyStream(step, tls.Server(server, serverTLS), clientPin)
			if err == nil {
				ServeIntentPin(step, stream, custodian, scope.node, scope.reviewed, false)
			}
		}()
		return upgradegrant.OpenCustodyStream(step, tls.Client(client, readerTLS), serverPin)
	}
	data, err := lockData(scope.dataDir)
	journalOK(t, err)
	defer data.Close()
	opt, err := os.Open("/opt")
	journalOK(t, err)
	defer opt.Close()
	target := filepath.Join(releaseRoot, "releases", c.f.b.TargetAgentSHA256)
	trackBridgePath(t, target)
	trackBridgePath(t, filepath.Join(target, "node-agent"))
	before, err := scanInterruptedJournal(data)
	journalOK(t, err)
	attempt := "0001-" + scope.reviewed
	binding := upgradeReplayBinding{FromReceiptSHA256: c.f.b.FromReceiptSHA256, PlanSHA256: scope.reviewed, AuthorizationSHA256: c.f.b.AuthorizationSHA256}
	intent := upgradeJSON(t, upgradeJournalStage{"intent", binding, scope.reviewed})
	staged := upgradeJSON(t, upgradeJournalStage{"staged", binding, hash(intent)})
	want := map[string]string{"plan.json": next.Plan, "intent.json": string(intent), "staged.json": string(staged)}
	if before.pending != "" || !reflect.DeepEqual(before.attempts, []string{attempt}) || !reflect.DeepEqual(before.records[attempt], want) {
		t.Fatal("unexpected post-exit journal")
	}
	if mode == "signed_owner_unverified" {
		checkOccupiedUnverified(t, ctx, owner, reader, data, opt, c, next.Observation, before)
		return
	}
	if mode == "signed_owner_rollback" {
		checkOccupiedRollback(t, ctx, owner, reader, data, opt, c, next.Observation, before)
		return
	}
	if owned {
		checkOccupiedReview(t, ctx, owner, reader, data, opt, c, next.Observation, before)
		return
	}
	review := func() (upgradeDisposition, bool, error) {
		return c.w.reviewReservedReleasesLocked(ctx, data, opt, c.s, c.prior, c.rows, scope.reviewed, next.Observation, bootstrap.Admission, reader)
	}
	reads := *c.reads
	got, present, err := review()
	if err != nil || !present || got != upgradeInspectAdmission || *c.reads != reads+4 {
		t.Fatal("post-exit review lost the original reservation", err)
	}
	// The same local file must be useless without the independent pin.
	pin := filepath.Join(remote, scope.reviewed+".intent.pin")
	journalOK(t, os.Rename(pin, pin+".withheld"))
	got, present, err = review()
	if err != ErrRecoveryRequired || present || got != upgradeRetainUnknown || *c.reads != reads+4 {
		t.Fatal("post-exit review trusted local evidence")
	}
	after, err := scanInterruptedJournal(data)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("post-exit review changed the installation", err)
	}
}

// No controller-side signal or external PID selection. Close the custody
// pipes on error and always wait. The supervisor owns its writer's normal
// deadline and reap. A timeout, panic or ordinary exit cannot pass.
func waitForSupervisorExit(t *testing.T, ctx context.Context, local string, custodian *os.File, scope upgradeLaunchScope, bootstrap supervisorExitBootstrap, serverTLS, readerTLS *tls.Config) {
	t.Helper()
	name := "signed_supervisor_exit"
	env := []string{"PATH=/usr/bin:/bin", "SHAPEBOX_TEST_STAGE_TRANSPORT=1"}
	if bootstrap.OwnerPin != "" {
		name = "signed_owner_exit"
		env = append(env, "SHAPEBOX_TEST_STAGE_OWNER=1")
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestInstalledStageTransport$/^"+name+"$", "--", supervisorExitMode)
	cmd.Dir = local
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(upgradeJSON(t, bootstrap))
	var result, diagnostics boundedOutput
	cmd.Stdout, cmd.Stderr = &result, &diagnostics
	cmd.WaitDelay = time.Second

	// One publish and two read-only confirmations. The supervisor never
	// receives a directory handle for the independent custodian.
	var peers [3]net.Conn
	for i := range peers {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		journalOK(t, err)
		client := os.NewFile(uintptr(pair[0]), "fixture-custody-client")
		defer client.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, client)
		peers[i] = exitStream(t, os.NewFile(uintptr(pair[1]), "fixture-custodian"))
	}
	public, send, err := os.Pipe()
	journalOK(t, err)
	defer public.Close()
	defer send.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, send)
	journalOK(t, public.SetReadDeadline(scope.forward))
	journalOK(t, cmd.Start())
	defer func() {
		for _, peer := range peers {
			peer.Close()
		}
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	for _, f := range cmd.ExtraFiles {
		journalOK(t, f.Close())
	}
	raw, err := io.ReadAll(io.LimitReader(public, 4097))
	if err != nil || len(raw) > 4096 || bytes.Equal(raw, readerTLS.Certificates[0].Certificate[0]) {
		t.Fatal("invalid supervisor public identity", err)
	}
	publishTLS := serverTLS.Clone()
	roots, clientPin := exitPeer(t, raw)
	publishTLS.ClientCAs = roots
	step, cancel := context.WithDeadline(ctx, scope.forward)
	defer cancel()
	for i, peer := range peers {
		stream, err := upgradegrant.OpenCustodyStream(step, tls.Server(peer, publishTLS), clientPin)
		journalOK(t, err)
		journalOK(t, ServeIntentPin(step, stream, custodian, scope.node, scope.reviewed, i == 0))
	}
	err = cmd.Wait()
	if err == nil || cmd.ProcessState == nil || step.Err() != nil ||
		cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL ||
		result.buf.String() != supervisorExitReady || diagnostics.buf.Len() != 0 {
		t.Fatal("expected supervisor loss after a confirmed staged writer exit", err)
	}
}

func runExitingSupervisor(t *testing.T, ctx context.Context, boot, checked string, owned bool) {
	t.Helper()
	const name = "signed_staged"
	dir, err := os.Getwd()
	disposable := strings.HasPrefix(dir, "/tmp/TestInstalledStageTransport")
	if owned {
		base := filepath.Dir(dir)
		disposable = filepath.Dir(base) == "/root" && strings.HasPrefix(filepath.Base(base), "service-install-test-") &&
			filepath.Base(dir) == "intent"
	}
	if err != nil || !disposable || rootPath(dir, true) != nil || os.Getpid() <= 1 || os.Getppid() <= 1 {
		t.Fatal("unexpected disposable supervisor")
	}
	local, err := os.Open(dir)
	journalOK(t, err)
	defer local.Close()
	var bootstrap supervisorExitBootstrap
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8193))
	if err != nil || len(raw) > 8192 || !canonicalUpgradeRecord(string(raw), &bootstrap) || owned != (bootstrap.OwnerPin != "") {
		t.Fatal("invalid supervisor bootstrap")
	}
	clientTLS, _ := custodyTLSFixture(t)
	roots, serverPin := exitPeer(t, bootstrap.Custodian)
	clientTLS.RootCAs = roots
	// The custodian trusts the exact client leaf. Its acceptable names
	// therefore omit our ephemeral issuer. Present the sole client leaf
	// explicitly and keep normal TLS verification and both peer pins.
	clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &clientTLS.Certificates[0], nil
	}
	// Consume every inherited bootstrap descriptor before launching the
	// writer. FileConn duplicates the sockets with close-on-exec.
	var clients [3]net.Conn
	for i := range clients {
		if !inheritedUpgradeFile(3+i, unix.S_IFSOCK) {
			t.Fatal("missing supervisor custody socket")
		}
	}
	if !inheritedUpgradeFile(6, unix.S_IFIFO) {
		t.Fatal("missing supervisor identity pipe")
	}
	for i := range clients {
		fd := 3 + i
		unix.CloseOnExec(fd)
		clients[i] = exitStream(t, os.NewFile(uintptr(fd), "supervisor-custody"))
	}
	leaf := os.NewFile(6, "supervisor-public-leaf")
	cert := clientTLS.Certificates[0].Certificate[0]
	written, err := leaf.Write(cert)
	if err != nil || written != len(cert) || leaf.Close() != nil {
		t.Fatal("failed to publish supervisor public leaf")
	}
	public := readBridgePublic(t)
	scope, err := installedLaunchScope(hash([]byte(public.Plan)), public.Plan, public.Observation, public.Forward)
	if err != nil || scope.boot != boot || time.Until(scope.forward) > 20*time.Second ||
		!strings.HasPrefix(scope.dataDir, "/tmp/TestInstalledStageTransport") || filepath.Clean(scope.dataDir) != scope.dataDir || dir == scope.dataDir {
		t.Fatal("unexpected signed scope")
	}
	input := public.testInput(t, scope)
	_, listener := witnessExchangeFixture(t)
	lost := make(chan struct{})
	check := func(step context.Context) error { return step.Err() }
	var grant *upgradeLaunchGrant
	if owned {
		root, err := os.Open(filepath.Join(filepath.Dir(dir), "owner"))
		journalOK(t, err)
		defer root.Close()
		pin, err := pinUpgradeOwner(root)
		if err != nil || fixtureOwnerPin(t, pin) != bootstrap.OwnerPin {
			t.Fatal("changed pre-launch owner identity")
		}
		lease, err := acquireUpgradeOwnerLease(ctx, root, pin, scope, lost, check)
		journalOK(t, err)
		defer lease.finishLaunch(false)
		grant = lease.grant
	} else {
		grant = newUpgradeLaunchGrant(scope, lost, check)
	}
	parent, err := newInstalledParent(ctx, scope, grant, public.Observation, input, listener)
	journalOK(t, err)
	life := parent.life
	defer life.Close()
	ticket := scope.admissionTicket(parent.trust)
	if len(ticket) == 0 || hash(ticket) != bootstrap.Admission {
		t.Fatal("supervisor received another scope")
	}
	if owned {
		journalOK(t, life.reserveLaunch(parent.trust))
	}
	opened := 0
	archive := upgradeIntentArchive{dir: local, pin: IntentPinClient{Node: scope.node, Plan: scope.reviewed}}
	archive.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
		if opened >= len(clients) {
			return nil, ErrRecoveryRequired
		}
		conn := clients[opened]
		opened++
		return upgradegrant.OpenCustodyStream(step, tls.Client(conn, clientTLS), serverPin)
	}
	retain := func(step context.Context, at time.Time, historical string) error {
		if owned {
			return life.retainOwnedIntent(step, archive, bootstrap.Admission, at, historical)
		}
		return archive.retain(step, scope, bootstrap.Admission, at, historical, (*os.File).Sync)
	}
	var checks int
	peer := transportObserver(t, ctx, []byte(public.Observation), scope.reviewed, boot, name, &checks, &parent.input)
	guard := peer.protected
	peer.protected = func(step context.Context, stopped bool) error {
		return life.guard(step, func(current context.Context) error { return guard(current, stopped) })
	}
	binary, err := os.Open("/proc/self/exe")
	journalOK(t, err)
	defer binary.Close()
	image, err := upgradeLauncherStamp(binary)
	journalOK(t, err)
	serve := func(step context.Context, child installedStagePeer) error {
		defer child.socket.Close()
		if child.lifetime != life || !life.acceptsObservation(step, scope.reviewed, public.Plan, public.Observation) {
			return ErrRecoveryRequired
		}
		return peer.serveStages(step, child.socket, child.pid, image, retain)
	}
	args := []string{"-test.run=^TestInstalledStageTransport$", "--", "stage-transport-child", name}
	clean, err := life.runChild(binary, args, ticket, serve, checked+name+"\nPASS\n")
	if !clean || err != ErrRecoveryRequired || life.running || life.waitedAt.IsZero() || life.intact(life.forward) != nil ||
		opened != 3 || checks == 0 || !peer.failed.Load() || peer.retired.Load() || peer.released || peer.complete ||
		peer.admissionClosed.Load() || len(peer.times) != 2 || !peer.files.releases.targetPresent || peer.journal == nil ||
		len(peer.journal.records["0001-"+scope.reviewed]) != 3 {
		t.Fatal("supervisor did not witness and reap the staged writer")
	}
	if got, err := peer.wait(ctx, scope.reviewed); err != ErrRecoveryRequired || !reflect.ValueOf(got).IsZero() {
		t.Fatal("staging interruption released rollback evidence")
	}
	// The stage channel has closed and runChild has waited for this
	// supervisor's only child. Kill only this disposable test process.
	n, err := os.Stdout.WriteString(supervisorExitReady)
	if err != nil || n != len(supervisorExitReady) {
		t.Fatal("failed to record the post-reap boundary")
	}
	journalOK(t, unix.Kill(os.Getpid(), unix.SIGKILL))
}
