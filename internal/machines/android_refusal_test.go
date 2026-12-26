package machines

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androiddisplay"
	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestexec"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
)

func refusalFixture(t *testing.T) (guestexec.Command, androidops.Result) {
	t.Helper()
	b := androidops.Binding{Version: 2, GuestBootID: "11111111-2222-3333-4444-555555555555", AgentEpoch: strings.Repeat("b", 32), ProfileSHA256: strings.Repeat("c", 64), ContainerID: strings.Repeat("d", 64), ContainerEpoch: strings.Repeat("e", 64)}
	now := time.Now().UTC()
	c := fs.Command{Version: fs.Version, Runtime: fs.Runtime{GuestBootID: b.GuestBootID, AgentEpoch: strings.Repeat("f", 32), ProjectID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("1", 32), Action: fs.ActionPut, Name: "app.apk", Size: 3, ContentSHA256: strings.Repeat("2", 64), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, e := c.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	d := fs.Descriptor{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
	dh, e := d.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	q := androidops.Request{Version: 1, DeviceID: c.MachineID, Action: "install", Binding: &b, Upload: &androidops.Upload{Command: c, Descriptor: d, Receipt: fs.Receipt{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}}}
	if !q.Valid() {
		t.Fatal("install request fixture invalid")
	}
	exec := strings.Repeat("9", 32)
	return guestexec.Command{ExecID: exec, Android: &q}, androidops.Result{Version: 1, OperationID: exec, DeviceID: q.DeviceID, Action: "install", Binding: b, Package: "org.example.arm", Refusal: androidops.RefusalNativeABI, APKNativeABIs: []string{"arm64-v8a"}}
}

func completedRecord(t *testing.T, id string, result any) ExecRecord {
	t.Helper()
	raw, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	code := 0
	return ExecRecord{ID: id, Status: "completed", Result: &guestexec.Result{Status: "completed", ExitCode: &code, Stdout: raw}}
}

// The operation read presents a typed refusal only when the guest's result is
// a valid install refusal for this exact request and the record is complete.
func TestAndroidOperationPresentsTypedInstallRefusal(t *testing.T) {
	c, refused := refusalFixture(t)
	got := androidRefusal(c, completedRecord(t, c.ExecID, refused))
	if got == nil || got.Code != "apk_native_abi_unsupported" || got.Package != "org.example.arm" || !slices.Equal(got.APKNativeABIs, []string{"arm64-v8a"}) || got.Installed {
		t.Fatalf("refusal %+v", got)
	}
	raw, _ := json.Marshal(ExecRecord{ID: "x", AndroidRefusal: got})
	if !strings.Contains(string(raw), `"android_refusal":{"code":"apk_native_abi_unsupported"`) {
		t.Fatal("API field", string(raw))
	}
	if raw, _ = json.Marshal(ExecRecord{ID: "x"}); strings.Contains(string(raw), "android_refusal") {
		t.Fatal("refusal field on an ordinary record")
	}
	installed := refused
	installed.Refusal, installed.APKNativeABIs, installed.Package, installed.InstalledSHA256 = "", nil, "org.example.app", c.Android.Upload.Descriptor.ContentSHA256
	for name, r := range map[string]ExecRecord{
		"installed":      completedRecord(t, c.ExecID, installed),
		"pending":        {ID: c.ExecID, Status: "pending"},
		"foreign op":     completedRecord(t, c.ExecID, func() androidops.Result { x := refused; x.OperationID = strings.Repeat("8", 32); return x }()),
		"invalid result": completedRecord(t, c.ExecID, func() androidops.Result { x := refused; x.APKNativeABIs = []string{"x86_64"}; return x }()),
		"nonzero exit": func() ExecRecord {
			r := completedRecord(t, c.ExecID, refused)
			code := 1
			r.Result.ExitCode = &code
			return r
		}(),
		"truncated":       func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Result.Truncated = true; return r }(),
		"timed out":       func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Result.TimedOut = true; return r }(),
		"canceled":        func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Result.Canceled = true; return r }(),
		"record rejected": func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Status = "rejected"; return r }(),
		"result unknown":  func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Result.Status = "unknown"; return r }(),
		"no exit code":    func() ExecRecord { r := completedRecord(t, c.ExecID, refused); r.Result.ExitCode = nil; return r }(),
	} {
		if androidRefusal(c, r) != nil {
			t.Errorf("%s presented as a refusal", name)
		}
	}
	other := c
	list := *c.Android
	list.Action, list.Upload = "list", nil
	other.Android = &list
	if androidRefusal(other, completedRecord(t, c.ExecID, refused)) != nil {
		t.Error("refusal presented for a non-install request")
	}
	if androidRefusal(guestexec.Command{ExecID: c.ExecID}, completedRecord(t, c.ExecID, refused)) != nil {
		t.Error("refusal presented for a generic exec")
	}
}

// The pre-install check and the published limitations name the same ABI and
// code, and the limitations state every completed surface.
func TestAndroidLimitationsMatchPreinstallCheck(t *testing.T) {
	l := androidruntime.TemplateLimitations()
	if !slices.Equal(l.NativeABIs, []string{androidops.SupportedNativeABI}) || l.PreinstallABIRefusal != androidops.RefusalNativeABI {
		t.Fatalf("limitations %v/%q, pre-install check %q/%q", l.NativeABIs, l.PreinstallABIRefusal, androidops.SupportedNativeABI, androidops.RefusalNativeABI)
	}
	if l.GuestNetwork != "isolated_no_nic" || l.Audio || l.Camera || l.Sensors || l.RuntimeAcceptance != "pending" {
		t.Fatalf("limitations %+v", l)
	}
	text := strings.Join(l.Statements, "\n")
	for _, phrase := range []string{"apk_native_abi_unsupported", "refused before install", "No network", "no external network interface", "No audio, camera, microphone or hardware sensors", "no device passthrough", "Runtime acceptance is pending", "fixed in source", "No Google Play services", "Software rendering only", "720x1280", "no raw ADB"} {
		if !strings.Contains(text, phrase) {
			t.Errorf("statements lack %q", phrase)
		}
	}
	if androiddisplay.FrameInterval != 2*time.Second || !strings.Contains(text, "at least two seconds between screen captures") {
		t.Errorf("viewer disclosure does not match the capture interval %v", androiddisplay.FrameInterval)
	}
	if len(l.Statements) != 9 {
		t.Errorf("%d statements", len(l.Statements))
	}
	for _, s := range l.Statements {
		// The UI drops a statement over 512 characters (android_ui.js).
		if len(s) == 0 || len(s) > 512 {
			t.Errorf("statement length %d", len(s))
		}
	}
	raw, e := json.Marshal(Template{ID: "t", Android: androidTemplateInfo()})
	if e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{`"guest_network":"isolated_no_nic"`, `"audio":false`, `"camera":false`, `"sensors":false`, `"preinstall_abi_refusal":"apk_native_abi_unsupported"`, `"runtime_acceptance":"pending"`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("template discovery lacks %s", field)
		}
	}
}
