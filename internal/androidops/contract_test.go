package androidops

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/androidorientation"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func binding() Binding {
	return Binding{2, "11111111-2222-3333-4444-555555555555", strings.Repeat("b", 32), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)}
}
func TestTypedActionBounds(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	if !q.Valid() {
		t.Fatal("valid")
	}
	for _, a := range []string{"shell", "adb", "install", "describe"} {
		c := q
		c.Action = a
		if c.Valid() {
			t.Fatal(a)
		}
	}
	q.Action = "launch"
	q.Package = "com.example.app"
	if !q.Valid() {
		t.Fatal("launch")
	}
	for _, p := range []string{"--help", "com.example;id", "com/example", "com.example..app"} {
		q.Package = p
		if q.Valid() {
			t.Fatal(p)
		}
	}
}
func TestResultIdentityAndSortedBounds(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	op := strings.Repeat("e", 32)
	r := Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: "list", Binding: b, Packages: []string{"com.example.app"}}
	if !r.ValidFor(q, op) {
		t.Fatal("valid")
	}
	r.Binding.AgentEpoch = strings.Repeat("f", 32)
	if r.ValidFor(q, op) {
		t.Fatal("foreign epoch")
	}
	r.Binding = b
	r.Packages = []string{"com.example.z", "com.example.a"}
	if r.ValidFor(q, op) {
		t.Fatal("order")
	}
	if !ValidActivity("com.example.app/.MainActivity", "com.example.app") || ValidActivity("com.other/.MainActivity", "com.example.app") || ValidActivity("com.example.app/.MainActivity;id", "com.example.app") {
		t.Fatal("component")
	}
}

func TestOldBindingAndContainerRestartRefused(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "list", Binding: &b}
	b.Version = 1
	if q.Valid() {
		t.Fatal("legacy binding accepted")
	}
	b.Version = 2
	b.ContainerEpoch = ""
	if q.Valid() {
		t.Fatal("missing incarnation")
	}
	b = binding()
	r := Result{Version: 1, OperationID: strings.Repeat("e", 32), DeviceID: q.DeviceID, Action: q.Action, Binding: b}
	r.Binding.ContainerEpoch = strings.Repeat("f", 64)
	if r.ValidFor(q, r.OperationID) {
		t.Fatal("restarted container accepted")
	}
}

func TestInstallRetainsIndependentFileStreamEpoch(t *testing.T) {
	b := binding()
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
	r := fs.Receipt{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}
	q := Request{Version: 1, DeviceID: c.MachineID, Action: "install", Binding: &b, Upload: &Upload{Command: c, Descriptor: d, Receipt: r}}
	if !q.Valid() {
		t.Fatal("independent channel epoch refused")
	}
	// Matching epochs are not required, but exact common guest boot still is.
	b.GuestBootID = "22222222-2222-3333-4444-555555555555"
	if q.Valid() {
		t.Fatal("foreign guest upload accepted")
	}
}

func TestLogcatTypedBoundsAndIdentity(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "logcat", Binding: &b}
	op := strings.Repeat("e", 32)
	r := Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: q.Action, Binding: b, Log: strings.Repeat("\x00", MaxLogBytes), LogTruncated: true}
	raw, _ := json.Marshal(r)
	if _, e := DecodeResult(raw, q, op); e != nil {
		t.Fatal(e)
	}
	for _, change := range []string{"size", "utf8", "binding", "package", "operation"} {
		t.Run(change, func(t *testing.T) {
			bad := r
			switch change {
			case "size":
				bad.Log += "x"
			case "utf8":
				bad.Log = string([]byte{255})
			case "binding":
				bad.Binding.ContainerEpoch = strings.Repeat("f", 64)
			case "package":
				bad.Package = "com.example.app"
			case "operation":
				bad.OperationID = strings.Repeat("f", 32)
			}
			if bad.ValidFor(q, op) {
				t.Fatal("accepted", change)
			}
		})
	}
	q.Package = "com.example.app"
	if q.Valid() {
		t.Fatal("tenant filter accepted")
	}
	q.Package = ""
	q.Binding = nil
	if q.Valid() {
		t.Fatal("unbound log accepted")
	}
	q.Binding = &b
	q.Action = "list"
	r.Action = "list"
	if r.ValidFor(q, op) {
		t.Fatal("log on legacy action accepted")
	}
}

func TestUninstallPackageIdentity(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "uninstall", Binding: &b, Package: "org.example.app"}
	op := strings.Repeat("b", 32)
	r := Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: q.Action, Binding: b, Package: q.Package}
	if !q.Valid() || !r.ValidFor(q, op) {
		t.Fatal("valid uninstall rejected")
	}
	for _, p := range []string{"", "--user", "org.example.app;id"} {
		bad := q
		bad.Package = p
		if bad.Valid() {
			t.Fatal("unsafe package", p)
		}
	}
	r.Package = "org.other.app"
	if r.ValidFor(q, op) {
		t.Fatal("foreign package proof")
	}
	r.Package = q.Package
	r.Activity = "org.example.app/.Main"
	if r.ValidFor(q, op) {
		t.Fatal("foreign result fields")
	}
}

func TestTextLiteralBoundsAndExclusivePayload(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "text", Binding: &b, DisplayEpoch: strings.Repeat("e", 32), Text: " hello ; $(id) "}
	if !q.Valid() {
		t.Fatal("literal punctuation rejected")
	}
	for _, text := range []string{"", strings.Repeat("x", 4097), "\x00"} {
		q.Text = text
		if q.Valid() {
			t.Fatal("unsupported text accepted")
		}
	}
	q.Text = strings.Repeat("x", 4096)
	if !q.Valid() {
		t.Fatal("max text rejected")
	}
	q.Package = "org.example.app"
	if q.Valid() {
		t.Fatal("extra package accepted")
	}
	q.Package = ""
	q.Action = "describe"
	q.Binding = nil
	if q.Valid() {
		t.Fatal("text on describe accepted")
	}
}

func TestManagedTextPackageCannotBeTenantTarget(t *testing.T) {
	if TenantPackage("com.agentscloud.textime") || !TenantPackage("org.example.app") {
		t.Fatal("managed install package guard")
	}
	b := binding()
	for _, action := range []string{"launch", "uninstall"} {
		q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: action, Binding: &b, Package: "com.agentscloud.textime"}
		if q.Valid() {
			t.Fatal("managed helper targeted", action)
		}
	}
}

func TestOrientationRequiresCurrentDisplayEpochAndBoundResult(t *testing.T) {
	b := binding()
	q := Request{Version: 1, DeviceID: strings.Repeat("a", 32), Action: "orientation", Binding: &b, DisplayEpoch: strings.Repeat("e", 32), Orientation: "landscape"}
	op := strings.Repeat("b", 32)
	r := Result{Version: 1, OperationID: op, DeviceID: q.DeviceID, Action: q.Action, Binding: b, Display: &androidorientation.Snapshot{Epoch: strings.Repeat("f", 32), Orientation: "landscape", Width: 1280, Height: 720, Ready: true}}
	if !q.Valid() || !r.ValidFor(q, op) {
		t.Fatal("valid orientation rejected")
	}
	r.Display.Epoch = q.DisplayEpoch
	if r.ValidFor(q, op) {
		t.Fatal("old display epoch accepted")
	}
	r.Display.Epoch = strings.Repeat("f", 32)
	r.Display.Ready = false
	if r.ValidFor(q, op) {
		t.Fatal("pending rotation accepted")
	}
	q.Orientation = "upside-down"
	if q.Valid() {
		t.Fatal("unbounded orientation")
	}
	q.Orientation = "landscape"
	q.DisplayEpoch = ""
	if q.Valid() {
		t.Fatal("unbound orientation")
	}
	q.Action = "list"
	q.DisplayEpoch = strings.Repeat("e", 32)
	if q.Valid() {
		t.Fatal("extra orientation payload")
	}
}

func TestOperationObservationAndPrivateRequestChecks(t *testing.T) {
	requests, results := fuzzRequests(t)
	for i, q := range requests {
		r := results[i]
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeObservation(raw, q.DeviceID, fuzzOperation); err != nil {
			t.Fatalf("valid %s operation rejected: %v", q.Action, err)
		}
		// An internally consistent response may still belong to a different
		// request. Recording always requires the private request checks.
		switch q.Action {
		case "install":
			r.InstalledSHA256 = strings.Repeat("3", 64)
		case "orientation":
			q.DisplayEpoch = r.Display.Epoch
		case "launch", "uninstall":
			q.Package = "org.example.other"
		default:
			continue
		}
		raw, err = json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if !q.Valid() {
			t.Fatalf("invalid fixture %s", q.Action)
		}
		if _, err := DecodeResult(raw, q, fuzzOperation); err == nil {
			t.Fatalf("accepted mismatched private %s request", q.Action)
		}
	}
}
