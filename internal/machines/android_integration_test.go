//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAndroidAuthorityRejectsRevokedCrossProjectAndViewer(t *testing.T) {
	s, db, ctx, _, c, _ := execStoreFixture(t)
	session := strings.Repeat("9", 32)
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES($1,'operator',decode(repeat('99',32),'hex'),clock_timestamp()+interval '1 hour')`, session); e != nil {
		t.Fatal(e)
	}
	p := auth.Principal{User: auth.User{ID: "operator"}, SessionID: session}
	for _, test := range []struct{ name, project, actor, session string }{
		{"foreign project", "other", "operator", session}, {"viewer", execProject, "viewer", session}, {"foreign session", execProject, "operator", strings.Repeat("8", 32)},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := auth.Principal{User: auth.User{ID: test.actor}, SessionID: test.session}
			logBinding := androidops.Binding{Version: 2, GuestBootID: "11111111-2222-3333-4444-555555555555", AgentEpoch: strings.Repeat("a", 32), ProfileSHA256: strings.Repeat("b", 64), ContainerID: strings.Repeat("c", 64), ContainerEpoch: strings.Repeat("d", 64)}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-rotate-test", AndroidInput{Action: "orientation", Binding: &logBinding, Orientation: "landscape", DisplayEpoch: strings.Repeat("e", 32)}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("rotation authority", e)
			}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-text-test", AndroidInput{Action: "text", Binding: &logBinding, DisplayEpoch: strings.Repeat("e", 32), Text: "hello"}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("text authority", e)
			}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-uninstall-test", AndroidInput{Action: "uninstall", Binding: &logBinding, Package: "org.example.app"}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("uninstall authority", e)
			}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-logcat-test", AndroidInput{Action: "logcat", Binding: &logBinding}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("logcat authority", e)
			}
			if _, _, e := s.AdmitAndroid(ctx, q, test.project, c.MachineID, "android-test", AndroidInput{Action: "describe"}); !errors.Is(e, ErrUnauthorized) {
				t.Fatal(e)
			}
		})
	}
	if _, e := db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.AdmitAndroid(ctx, p, execProject, c.MachineID, "android-test", AndroidInput{Action: "describe"}); !errors.Is(e, ErrUnauthorized) {
		t.Fatal(e)
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = desktopPrincipal(ctx, tx, p, execProject, guestdesktop.ModeControl); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("late authorization accepted revoked session", e)
	}
}

// androidMachineFixture registers the Android runtime template on a
// requalified node and brings one Android machine to running.
func androidMachineFixture(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, Machine, Template, Template) {
	t.Helper()
	s, db, ctx, cert, _, legacy := execStoreFixture(t)
	shape := hostruntime.AndroidRuntimeShape()
	raw, _ := json.Marshal(shape)
	if e := s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 10, MemoryMiB: 20000, DiskMiB: 100000}); e != nil {
		t.Fatal(e)
	}
	if _, e := db.ExecContext(ctx, `UPDATE node_artifact_policies SET manifest=jsonb_set(manifest,'{kernel}',to_jsonb($1::text)) WHERE id=$2`, hostruntime.AndroidKernelSHA256, legacy.Spec.ArtifactPolicyID); e != nil {
		t.Fatal(e)
	}
	requalify(t, ctx, db, "node-a", qualificationtest.Requalification{Receipt: `jsonb_set(q.receipt,'{host_generation}',(q.receipt->'host_generation') || jsonb_build_object('runtime_profile',$2::jsonb,'runtime_profile_sha256',$3::text,'artifacts',(SELECT manifest FROM node_artifact_policies WHERE id=$4)))`, Args: []any{string(raw), shape.SHA256(), legacy.Spec.ArtifactPolicyID}})

	if _, e := db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles',jsonb_build_array($1::text),'runtime_profiles_generation_sha256',reported_generation) WHERE id='node-a'`, shape.SHA256()); e != nil {
		t.Fatal(e)
	}
	spec := TemplateSpec{Name: "android", Pool: "lab", ArtifactPolicyID: legacy.Spec.ArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	template, _, e := s.RegisterTemplate(ctx, "admin", "android", spec)
	if e != nil {
		t.Fatal(e)
	}
	m, _, e := s.Create(ctx, "operator", execProject, "android", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	current, e := s.NextCommand(ctx, cert)
	if e != nil || current == nil || current.MachineID != m.ID {
		t.Fatal(current, e)
	}
	if _, e = s.AckCommand(ctx, cert, current.OperationID, current.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := runtimeReport(*current, "running", true)
	report.Status.RuntimeProfile = &shape
	report.Status.RuntimeProfileSHA256 = shape.SHA256()
	report.Status.Evidence.CgroupLimits = map[string]string{"memory.max": strconv.FormatInt(shape.MemoryBudgetMiB()<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
	if _, _, e = s.ObserveRuntime(ctx, cert, report); e != nil {
		t.Fatal(e)
	}
	return s, db, ctx, cert, m, template, legacy
}

func TestAndroidQueueSessionBindingAndLateRevocation(t *testing.T) {
	s, db, ctx, cert, m, template, legacy := androidMachineFixture(t)
	viewer := terminalTestPrincipal(t, db, ctx, "viewer")
	desktop, _, e := s.CreateDesktop(ctx, viewer, execProject, m.ID, "android-native-view", "view")
	if e != nil || desktop.Discovery.Policy != guestdesktop.AndroidPolicy() {
		t.Fatal("Android native policy not selected", desktop, e)
	}
	landscape, _, e := s.CreateDesktop(ctx, viewer, execProject, m.ID, "android-landscape-view", "view", "landscape")
	if e != nil || landscape.Discovery.Policy != guestdesktop.AndroidLandscapePolicy() {
		t.Fatal("landscape not signed", e)
	}
	if _, _, e = s.CreateDesktop(ctx, viewer, execProject, m.ID, "android-landscape-view", "view", "portrait"); !errors.Is(e, ErrConflict) {
		t.Fatal("same key changed geometry", e)
	}
	if _, _, e = s.CreateDesktop(ctx, viewer, execProject, m.ID, "android-native-control", "control"); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("viewer admitted input", e)
	}
	p := terminalTestPrincipal(t, db, ctx, "operator")
	// Generic guest access would reach root, the loopback ADB server and Docker:
	// raw ADB at the control role. It is refused for Android runtimes.
	rawKey := "exec-v2-" + strconv.FormatInt(time.Now().Unix(), 10) + "-" + strings.Repeat("5", 32)
	if _, _, e = s.AdmitExec(ctx, "operator", execProject, m.ID, rawKey, ExecInput{Argv: []string{"/usr/bin/adb", "-s", "127.0.0.1:5555", "shell", "id"}, TimeoutMS: 1000, MaxOutputBytes: 1024}); !errors.Is(e, ErrRawAndroidAccess) {
		t.Fatal("generic exec admitted on Android", e)
	}
	if _, _, e = s.AdmitFile(ctx, "operator", execProject, m.ID, "android-raw-file", fileInput()); !errors.Is(e, ErrRawAndroidAccess) {
		t.Fatal("guest file admitted on Android", e)
	}
	if _, _, e = s.CreateTerminal(ctx, p, execProject, m.ID, "android-raw-terminal", terminalTestSpec()); !errors.Is(e, ErrRawAndroidAccess) {
		t.Fatal("terminal admitted on Android", e)
	}
	if _, _, e = s.CreatePreview(ctx, p, execProject, m.ID, "android-raw-preview", 5555, "route.preview.test"); !errors.Is(e, ErrRawAndroidAccess) {
		t.Fatal("preview admitted on Android", e)
	}
	var rawRows int
	if e = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_execs WHERE machine_id=$1)+(SELECT count(*) FROM machine_files WHERE machine_id=$1)+(SELECT count(*) FROM terminal_sessions WHERE machine_id=$1)+(SELECT count(*) FROM preview_routes WHERE machine_id=$1)`, m.ID).Scan(&rawRows); e != nil || rawRows != 0 {
		t.Fatal("refused raw access left durable state", rawRows, e)
	}
	discovery, e := s.DiscoverTemplates(ctx, "viewer", execProject)
	if e != nil {
		t.Fatal(e)
	}
	foundAndroid := false
	for _, d := range discovery.Templates {
		if d.ID == template.ID {
			foundAndroid = d.Android != nil && !d.Android.Limitations.ARMTranslation && !d.Android.Limitations.GooglePlayServices && d.Android.Limitations.Rendering == "software" && len(d.Android.ForkDisclosure.Copied) > 0
			if d.ForkDisclosure == nil || !reflect.DeepEqual(*d.ForkDisclosure, androidruntime.AndroidForkDisclosure()) {
				t.Fatal("Android template discovery lacks the top-level Android fork disclosure", d.ForkDisclosure)
			}
		} else if d.Android != nil {
			t.Fatal("non-Android template carries Android block", d.ID)
		} else if d.ForkDisclosure == nil || !reflect.DeepEqual(*d.ForkDisclosure, LinuxForkDisclosure()) {
			t.Fatal("Linux template discovery lacks the Linux fork disclosure", d.ID, d.ForkDisclosure)
		}
	}
	if !foundAndroid {
		t.Fatal("Android template discovery lacks limitations/fork block", discovery)
	}
	if d, e := s.ForkDisclosure(ctx, template.ID); e != nil || d == nil || d.Summary == "" {
		t.Fatal("Android fork disclosure", d, e)
	}
	if d, e := s.ForkDisclosure(ctx, legacy.ID); e != nil || d == nil || !reflect.DeepEqual(*d, LinuxForkDisclosure()) {
		t.Fatal("Linux template fork disclosure", d, e)
	}
	key := "exec-v2-" + strconv.FormatInt(time.Now().Unix(), 10) + "-" + strings.Repeat("6", 32)
	record, replayed, e := s.AdmitAndroid(ctx, p, execProject, m.ID, key, AndroidInput{Action: "describe"})
	if e != nil || replayed {
		t.Fatal(record, e)
	}
	replay, replayed, e := s.AdmitAndroid(ctx, p, execProject, m.ID, key, AndroidInput{Action: "describe"})
	if e != nil || !replayed || replay.ID != record.ID {
		t.Fatal(replay, e)
	}
	foreign := terminalTestPrincipal(t, db, ctx, "operator")
	if _, e = s.GetAndroid(ctx, foreign, execProject, m.ID, record.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other session read", e)
	}
	if _, e = s.GetExec(ctx, "operator", execProject, m.ID, record.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("raw endpoint read typed result", e)
	}
	delivered, e := s.NextExec(ctx, cert)
	if e != nil || delivered == nil || delivered.Android == nil || delivered.AuthSessionID != p.SessionID {
		t.Fatal(delivered, e)
	}
	hash, _ := delivered.SHA256()
	if _, e = s.AuthorizeExec(ctx, cert, record.ID, hash); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeExec(ctx, cert, record.ID, hash); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("revoked grant", e)
	}
}

// committedAndroidUpload drives one file-stream upload on the Android machine
// to committed, as `shapebox user file-upload` does before android-install.
func committedAndroidUpload(t *testing.T, s *Store, ctx context.Context, cert *x509.Certificate, p auth.Principal, machine, bootID string) FileTransfer {
	t.Helper()
	r, _, e := s.CreateFileTransfer(ctx, p, execProject, machine, "apk-upload", FileTransferInput{Action: "put", Name: "app.apk", Size: 4096, ContentSHA256: strings.Repeat("a", 64)})
	if e != nil {
		t.Fatal(e)
	}
	d, _, e := s.FileTransferDiscovery(ctx, p, execProject, machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := d.SHA256()
	if r, e = s.CompleteFileTransferDiscovery(ctx, cert, fs.DiscoveryResult{Version: 2, Discovery: d, RequestSHA256: hash, GuestBootID: bootID, AgentEpoch: strings.Repeat("b", 32)}); e != nil {
		t.Fatal(e)
	}
	c := *r.Command
	hash, _ = c.SHA256()
	descriptor := fs.Descriptor{Version: 2, TransferID: r.ID, CommandSHA256: hash, Size: c.Size, ContentSHA256: c.ContentSHA256}
	if _, _, e = s.AuthorizeFileTransfer(ctx, p, execProject, machine, r.ID, executiongrant.FileStreamPrepareScope, ""); e != nil {
		t.Fatal(e)
	}
	status := fs.Status{Command: c, State: "reserved", Descriptor: &descriptor}
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamPrepareScope, status); e != nil {
		t.Fatal(e)
	}
	ticket, e := s.IssueFileTransferTicket(ctx, p, execProject, machine, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	_, attachment, e := s.ConsumeFileTransferTicket(ctx, p, execProject, machine, r.ID, ticket.Ticket)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.AuthorizeFileTransfer(ctx, p, execProject, machine, r.ID, executiongrant.FileStreamWriteScope, attachment); e != nil {
		t.Fatal(e)
	}
	status.State = "prepared"
	if _, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamWriteScope, status); e != nil {
		t.Fatal(e)
	}
	_, g, e := s.AuthorizeFileTransfer(ctx, p, execProject, machine, r.ID, executiongrant.FileStreamCommitScope, "")
	if e != nil {
		t.Fatal(e)
	}
	dh, _ := descriptor.SHA256()
	status.State = "committed"
	status.Receipt = &fs.Receipt{Version: 2, TransferID: r.ID, CommandSHA256: hash, DescriptorSHA256: dh, State: "committed", CompletedAt: g.Payload.IssuedAt}
	if r, e = s.CompleteFileTransferStatus(ctx, cert, executiongrant.FileStreamCommitScope, status); e != nil || r.Phase != "committed" {
		t.Fatal("commit", r.Phase, e)
	}
	return r
}

// The operation read (GetAndroid) presents android_refusal only once the
// node has recorded the guest's typed refusal for this exact install, which
// needs a committed upload; the stable shapebox install key replays the one
// admission and a changed incarnation under it is a conflict (#852 review).
func TestAndroidInstallRefusalOnOperationRead(t *testing.T) {
	s, db, ctx, cert, m, _, _ := androidMachineFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	upload := committedAndroidUpload(t, s, ctx, cert, p, m.ID, boot)
	binding := androidops.Binding{Version: 2, GuestBootID: boot, AgentEpoch: strings.Repeat("a", 32), ProfileSHA256: strings.Repeat("b", 64), ContainerID: strings.Repeat("c", 64), ContainerEpoch: strings.Repeat("d", 64)}
	key := "vmctl-android-install-" + strings.Repeat("e", 32)
	in := AndroidInput{Action: "install", Binding: &binding, TransferID: upload.ID}
	record, replayed, e := s.AdmitAndroid(ctx, p, execProject, m.ID, key, in)
	if e != nil || replayed || record.AndroidRefusal != nil {
		t.Fatal(record, replayed, e)
	}
	again, replayed, e := s.AdmitAndroid(ctx, p, execProject, m.ID, key, in)
	if e != nil || !replayed || again.ID != record.ID {
		t.Fatal("stable install key did not replay the admission", again, e)
	}
	changed := binding
	changed.ContainerEpoch = strings.Repeat("f", 64)
	if _, _, e = s.AdmitAndroid(ctx, p, execProject, m.ID, key, AndroidInput{Action: "install", Binding: &changed, TransferID: upload.ID}); !errors.Is(e, ErrConflict) {
		t.Fatal("changed incarnation under the same install key", e)
	}
	delivered, e := s.NextExec(ctx, cert)
	if e != nil || delivered == nil || delivered.ExecID != record.ID || delivered.Android == nil || delivered.Android.Upload == nil || delivered.Android.Upload.Command.TransferID != upload.ID {
		t.Fatal(delivered, e)
	}
	hash, _ := delivered.SHA256()
	if _, e = s.AuthorizeExec(ctx, cert, record.ID, hash); e != nil {
		t.Fatal(e)
	}
	if r, e := s.GetAndroid(ctx, p, execProject, m.ID, record.ID); e != nil || r.Status != "pending" || r.AndroidRefusal != nil {
		t.Fatal("pending install presented a refusal", r, e)
	}
	refused := androidops.Result{Version: 1, OperationID: record.ID, DeviceID: m.ID, Action: "install", Binding: binding, Package: "org.example.arm", Refusal: androidops.RefusalNativeABI, APKNativeABIs: []string{"arm64-v8a", "armeabi-v7a"}}
	result := execResult(*delivered)
	if result.Stdout, e = json.Marshal(refused); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompleteExec(ctx, cert, *delivered, result); e != nil {
		t.Fatal(e)
	}
	for _, commit := range []bool{false, true} {
		got, err := unconfirmedRelease(t, ctx, s, commit).GetAndroid(ctx, p, execProject, m.ID, record.ID)
		checkRecoveryError(t, "Android result", err, got)
	}
	r, e := s.GetAndroid(ctx, p, execProject, m.ID, record.ID)
	if e != nil || r.Status != "completed" || r.AndroidRefusal == nil {
		t.Fatal("recorded refusal not presented", r, e)
	}
	got := *r.AndroidRefusal
	if got.Code != "apk_native_abi_unsupported" || got.Package != "org.example.arm" || got.Installed || !slices.Equal(got.APKNativeABIs, []string{"arm64-v8a", "armeabi-v7a"}) || !slices.Equal(got.SupportedABIs, []string{"x86_64"}) || got.Message == "" {
		t.Fatalf("refusal %+v", got)
	}
	raw, _ := json.Marshal(r)
	if !strings.Contains(string(raw), `"android_refusal":{"code":"apk_native_abi_unsupported"`) {
		t.Fatal("API record lacks android_refusal", string(raw))
	}
	if replay, replayed, e := s.AdmitAndroid(ctx, p, execProject, m.ID, key, in); e != nil || !replayed || replay.ID != record.ID || replay.AndroidRefusal != nil {
		t.Fatal("admission replay after completion", replay, e)
	}
	if _, e = s.GetAndroid(ctx, terminalTestPrincipal(t, db, ctx, "operator"), execProject, m.ID, record.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("other session read the refusal", e)
	}
	if _, e = s.GetExec(ctx, "operator", execProject, m.ID, record.ID); !errors.Is(e, ErrUnauthorized) {
		t.Fatal("raw exec read the typed install", e)
	}
}
