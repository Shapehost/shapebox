package androidops

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/androidorientation"
	fs "github.com/ccycv/agents-cloud/internal/guestfilestream"
)

func allocatedBytes(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

const fuzzOperation = "0123456789abcdef0123456789abcdef"

// fuzzRequests are host-built requests, one per action, each with the
// guest's correct result.
func fuzzRequests(tb testing.TB) ([]Request, []Result) {
	b := binding()
	device := strings.Repeat("a", 32)
	now := time.Now().UTC().Truncate(time.Second)
	c := fs.Command{Version: fs.Version, Runtime: fs.Runtime{GuestBootID: b.GuestBootID, AgentEpoch: strings.Repeat("f", 32), ProjectID: strings.Repeat("a", 32), MachineID: device, AssignmentID: strings.Repeat("c", 32), StartOperationID: strings.Repeat("d", 32), StartCommandSHA256: strings.Repeat("e", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("f", 64), MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: strings.Repeat("1", 32), Action: fs.ActionPut, Name: "app.apk", Size: 3, ContentSHA256: strings.Repeat("2", 64), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, e := c.SHA256()
	if e != nil {
		tb.Fatal(e)
	}
	d := fs.Descriptor{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, Size: c.Size, ContentSHA256: c.ContentSHA256}
	dh, e := d.SHA256()
	if e != nil {
		tb.Fatal(e)
	}
	upload := &Upload{Command: c, Descriptor: d, Receipt: fs.Receipt{Version: fs.Version, TransferID: c.TransferID, CommandSHA256: h, DescriptorSHA256: dh, State: "committed", CompletedAt: now}}
	display := &androidorientation.Snapshot{Epoch: strings.Repeat("f", 32), Orientation: "landscape", Width: 1280, Height: 720, Ready: true}
	base := Result{Version: 1, OperationID: fuzzOperation, DeviceID: device, Binding: b}
	with := func(action string, f func(*Result)) Result {
		r := base
		r.Action = action
		f(&r)
		return r
	}
	requests := []Request{
		{Version: 1, DeviceID: device, Action: "describe"},
		{Version: 1, DeviceID: device, Action: "list", Binding: &b},
		{Version: 1, DeviceID: device, Action: "logcat", Binding: &b},
		{Version: 1, DeviceID: device, Action: "uninstall", Binding: &b, Package: "org.example.app"},
		{Version: 1, DeviceID: device, Action: "launch", Binding: &b, Package: "org.example.app"},
		{Version: 1, DeviceID: device, Action: "orientation", Binding: &b, DisplayEpoch: strings.Repeat("e", 32), Orientation: "landscape"},
		{Version: 1, DeviceID: device, Action: "text", Binding: &b, DisplayEpoch: strings.Repeat("e", 32), Text: "hello"},
		{Version: 1, DeviceID: device, Action: "install", Binding: &b, Upload: upload},
	}
	results := []Result{
		with("describe", func(r *Result) { r.Display = display }),
		with("list", func(r *Result) { r.Packages = []string{"com.example.a", "org.example.app"} }),
		with("logcat", func(r *Result) { r.Log, r.LogTruncated = "line\n", true }),
		with("uninstall", func(r *Result) { r.Package = "org.example.app" }),
		with("launch", func(r *Result) { r.Package, r.Activity = "org.example.app", "org.example.app/.Main" }),
		with("orientation", func(r *Result) { r.Display = display }),
		with("text", func(*Result) {}),
		with("install", func(r *Result) { r.InstalledSHA256, r.Package = c.ContentSHA256, "org.example.app" }),
	}
	for i, q := range requests {
		if !q.Valid() || !results[i].ValidFor(q, fuzzOperation) {
			tb.Fatalf("fixture %s is not valid", q.Action)
		}
	}
	return requests, results
}

// FuzzDecodeResult feeds guest-controlled Android action stdout to
// DecodeResult for each host request. Properties: no panic; nothing above
// 16 KiB is accepted and decoding allocates a bounded multiple of the input;
// an accepted result is bound to its request (operation, device, action,
// binding), carries only the members its action allows, re-encodes to a
// result that is accepted again, and is refused with an unknown member or a
// trailing value.
func FuzzDecodeResult(f *testing.F) {
	requests, results := fuzzRequests(f)
	for i, r := range results {
		raw, _ := json.Marshal(r)
		f.Add(uint8(i), raw)
		r.Binding.ContainerEpoch = strings.Repeat("0", 64)
		raw, _ = json.Marshal(r)
		f.Add(uint8(i), raw)
	}
	f.Add(uint8(1), []byte(`{"version":1,"packages":["b.b","a.a"]}`))
	f.Add(uint8(2), []byte(`{"version":1,"log":"`+strings.Repeat("x", MaxLogBytes+1)+`"}`))
	f.Fuzz(func(t *testing.T, which uint8, raw []byte) {
		i := int(which) % len(requests)
		q := requests[i]
		var got Result
		var err error
		alloc := allocatedBytes(func() { got, err = DecodeResult(raw, q, fuzzOperation) })
		if alloc > uint64(64*len(raw))+1<<20 {
			t.Fatalf("allocated %d bytes for %d input bytes", alloc, len(raw))
		}
		if err != nil {
			if err != ErrInvalid {
				t.Fatalf("untyped refusal %v", err)
			}
			return
		}
		if len(raw) > 16384 {
			t.Fatalf("accepted %d bytes", len(raw))
		}
		if got.Version != 1 || got.OperationID != fuzzOperation || got.DeviceID != q.DeviceID || got.Action != q.Action || !got.Binding.Valid() || (q.Binding != nil && got.Binding != *q.Binding) {
			t.Fatalf("%s: accepted an unbound result: %s", q.Action, raw)
		}
		if (q.Action != "logcat" && (got.Log != "" || got.LogTruncated)) || len(got.Log) > MaxLogBytes || len(got.Packages) > MaxPackages {
			t.Fatalf("%s: accepted out-of-bounds members: %s", q.Action, raw)
		}
		for j := 1; j < len(got.Packages); j++ {
			if got.Packages[j-1] >= got.Packages[j] {
				t.Fatalf("%s: accepted unsorted packages", q.Action)
			}
		}
		if q.Action == "install" && got.InstalledSHA256 != q.Upload.Descriptor.ContentSHA256 {
			t.Fatalf("install: accepted a foreign digest")
		}
		if (q.Action == "uninstall" || q.Action == "launch") && got.Package != q.Package {
			t.Fatalf("%s: accepted a foreign package", q.Action)
		}
		again, e := json.Marshal(got)
		if e != nil {
			t.Fatal(e)
		}
		if _, e := DecodeResult(again, q, fuzzOperation); e != nil {
			t.Fatalf("%s: re-encoded result refused: %s", q.Action, again)
		}
		trimmed := bytes.TrimRight(raw, " \t\r\n")
		if trimmed[len(trimmed)-1] == '}' && len(trimmed) > 2 {
			extended := append(append([]byte{}, trimmed[:len(trimmed)-1]...), []byte(`,"fuzz_unknown_member":1}`)...)
			if _, e := DecodeResult(extended, q, fuzzOperation); e == nil {
				t.Fatalf("%s: unknown member accepted", q.Action)
			}
		}
		if _, e := DecodeResult(append(append([]byte{}, raw...), " {}"...), q, fuzzOperation); e == nil {
			t.Fatalf("%s: trailing value accepted", q.Action)
		}
	})
}

func zipManifest(tb testing.TB, manifest []byte, method uint16) []byte {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	w, e := z.CreateHeader(&zip.FileHeader{Name: "AndroidManifest.xml", Method: method})
	if e == nil {
		_, e = w.Write(manifest)
	}
	if e == nil {
		e = z.Close()
	}
	if e != nil {
		tb.Fatal(e)
	}
	return out.Bytes()
}

// FuzzManifestPackage feeds the binary AndroidManifest.xml parser directly
// (the archive layer rarely lets a mutated manifest through intact).
// Properties: no panic; allocation bounded by the decoded-string budget, not
// by declared counts or lengths; an accepted package is a valid package name;
// the same manifest inside a minimal APK gives the same answer through
// APKPackage.
func FuzzManifestPackage(f *testing.F) {
	for _, utf8Pool := range []bool{true, false} {
		f.Add(manifestFixture("org.example.application", utf8Pool))
		f.Add(manifestFixture("org.example;id", utf8Pool))
	}
	f.Add([]byte{3, 0, 8, 0, 8, 0, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > maxManifest {
			return
		}
		var p string
		var err error
		alloc := allocatedBytes(func() { p, err = manifestPackage(raw) })
		if alloc > uint64(4*len(raw))+4<<20 {
			t.Fatalf("allocated %d bytes for a %d-byte manifest", alloc, len(raw))
		}
		if err == nil && !ValidPackage(p) {
			t.Fatalf("accepted invalid package %q", p)
		}
		if err != nil && err != ErrInvalid {
			t.Fatalf("untyped refusal %v", err)
		}
		if len(raw) == 0 {
			return
		}
		apk := zipManifest(t, raw, zip.Store)
		q, e := APKPackage(bytes.NewReader(apk), int64(len(apk)))
		if q != p || (e == nil) != (err == nil) {
			t.Fatalf("APKPackage %q %v, manifestPackage %q %v", q, e, p, err)
		}
	})
}

// FuzzAPKPackage feeds a whole guest-uploaded APK to APKPackage. Properties:
// no panic; allocation bounded by the manifest and central-directory caps,
// not by declared sizes; an accepted package is valid and is what the one
// AndroidManifest.xml entry of the archive declares.
func FuzzAPKPackage(f *testing.F) {
	m := manifestFixture("org.example.application", true)
	f.Add(zipManifest(f, m, zip.Store))
	f.Add(zipManifest(f, m, zip.Deflate))
	f.Add(zipManifest(f, manifestFixture("org.example.application", false), zip.Deflate))
	f.Add(zipManifest(f, []byte("not binary XML"), zip.Store))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var p string
		var err error
		alloc := allocatedBytes(func() { p, err = APKPackage(bytes.NewReader(raw), int64(len(raw))) })
		if alloc > uint64(8*len(raw))+24<<20 {
			t.Fatalf("allocated %d bytes for a %d-byte APK", alloc, len(raw))
		}
		if err != nil {
			if err != ErrInvalid {
				t.Fatalf("untyped refusal %v", err)
			}
			return
		}
		if !ValidPackage(p) {
			t.Fatalf("accepted invalid package %q", p)
		}
		z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if e != nil {
			t.Fatalf("accepted an archive archive/zip refuses: %v", e)
		}
		manifests := 0
		for _, file := range z.File {
			if file.Name == "AndroidManifest.xml" {
				manifests++
			}
		}
		if manifests != 1 {
			t.Fatalf("accepted an archive with %d manifests", manifests)
		}
		// The ABI set is exactly what nativeABI reads from the central
		// directory names, sorted and unique, and a refusal list is valid.
		a, e := InspectAPK(bytes.NewReader(raw), int64(len(raw)))
		if e != nil || a.Package != p {
			t.Fatalf("InspectAPK %q %v, APKPackage %q", a.Package, e, p)
		}
		want := []string{}
		for _, file := range z.File {
			if abi, ok := nativeABI(file.Name); ok && !slices.Contains(want, abi) {
				want = append(want, abi)
			}
		}
		slices.Sort(want)
		if !slices.Equal(a.NativeABIs, want) {
			t.Fatalf("ABIs %v, central directory %v", a.NativeABIs, want)
		}
		if !a.Installable() && !ValidRefusedABIs(a.NativeABIs) {
			t.Fatalf("refusal list %v invalid", a.NativeABIs)
		}
	})
}

// FuzzNativeABI checks the entry-name rule: a claimed ABI is a known name or
// OtherABI, and only lib/ entries whose last element is lib*.so claim one.
func FuzzNativeABI(f *testing.F) {
	for _, name := range []string{"lib/x86_64/libfoo.so", "lib/arm64-v8a/libfoo.so", "lib/x86_64/a/libfoo.so", "lib/libfoolong.so", "assets/lib/x86/libfoo.so", "lib/x86_64/"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		abi, ok := nativeABI(name)
		if !ok {
			if abi != "" {
				t.Fatalf("no claim but ABI %q", abi)
			}
			return
		}
		base := name[strings.LastIndexByte(name, '/')+1:]
		if !strings.HasPrefix(name, "lib/") || len(name) < 14 || !strings.HasPrefix(base, "lib") || !strings.HasSuffix(base, ".so") || !safeLibraryName(base) {
			t.Fatalf("%q claims %q", name, abi)
		}
		if abi != OtherABI && (!slices.Contains(knownABIs, abi) || name != "lib/"+abi+"/"+base) {
			t.Fatalf("%q claims %q", name, abi)
		}
	})
}
