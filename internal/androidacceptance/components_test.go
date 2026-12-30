package androidacceptance

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/machines"
)

// rfbServer plays the gateway side of the native Android RFB contract.
func rfbServer(t *testing.T, conn net.Conn, width, height int, pixelFormat []byte, inputs chan<- []byte) {
	t.Helper()
	defer conn.Close()
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, e := io.ReadFull(conn, b); e != nil {
			return nil
		}
		return b
	}
	conn.Write(rfbVersion)
	if string(read(12)) != string(rfbVersion) {
		return
	}
	conn.Write([]byte{1, 1})
	read(1)
	conn.Write([]byte{0, 0, 0, 0})
	read(1)
	header := make([]byte, 24)
	binary.BigEndian.PutUint16(header[0:2], uint16(width))
	binary.BigEndian.PutUint16(header[2:4], uint16(height))
	copy(header[4:20], pixelFormat)
	binary.BigEndian.PutUint32(header[20:24], 3)
	conn.Write(append(header, 'a', 'n', 'd'))
	set := read(20)
	if set == nil {
		return // the client refused the server's ServerInit
	}
	if string(set[4:20]) != string(clientPixelFormat) {
		t.Error("client pixel format differs")
		return
	}
	if enc := read(8); string(enc) != string([]byte{2, 0, 0, 1, 0, 0, 0, 0}) {
		t.Error("client must request only Raw encoding")
		return
	}
	for {
		kind := read(1)
		if kind == nil {
			return
		}
		switch kind[0] {
		case 3:
			req := read(9)
			if req[0] != 0 || binary.BigEndian.Uint16(req[5:7]) != uint16(width) {
				t.Error("non-incremental full request expected")
			}
			// Two rectangles covering the top and bottom halves.
			msg := []byte{0, 0, 0, 2}
			for _, r := range [][2]int{{0, height / 2}, {height / 2, height - height/2}} {
				rect := make([]byte, 12)
				binary.BigEndian.PutUint16(rect[2:4], uint16(r[0]))
				binary.BigEndian.PutUint16(rect[4:6], uint16(width))
				binary.BigEndian.PutUint16(rect[6:8], uint16(r[1]))
				msg = append(msg, rect...)
				px := make([]byte, width*r[1]*4)
				for i := 0; i < len(px); i += 4 {
					px[i], px[i+1], px[i+2] = 170, 205, 245
				}
				msg = append(msg, px...)
			}
			conn.Write(msg)
		case 5:
			inputs <- append([]byte{5}, read(5)...)
		default:
			t.Errorf("unexpected client message %d", kind[0])
			return
		}
	}
}

func TestRFBViewerGeometryBounds(t *testing.T) {
	for _, size := range [][2]int{{0, 1}, {1, 0}, {1281, 1}, {1, 1281}} {
		w, h := size[0], size[1]
		t.Run(fmt.Sprintf("%dx%d", w, h), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go rfbServer(t, server, w, h, serverPixelFormat, nil)
			if _, err := NewRFBViewer(client, w, h, nil); err == nil {
				t.Fatal("accepted out-of-bounds display")
			}
		})
	}
}

func TestRFBViewerFrameCoverage(t *testing.T) {
	const width, height = 65, 2
	update := func(x, w int, value byte) []byte {
		msg := make([]byte, 16+w*height*4)
		msg[3] = 1 // one raw rectangle
		binary.BigEndian.PutUint16(msg[4:6], uint16(x))
		binary.BigEndian.PutUint16(msg[8:10], uint16(w))
		binary.BigEndian.PutUint16(msg[10:12], height)
		for i := 16; i < len(msg); i += 4 {
			msg[i] = value
		}
		return msg
	}
	for _, name := range []string{"missing_column", "late_column"} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			v := &RFBViewer{conn: client, width: width, height: height, fb: make([]byte, width*height*4), now: time.Now}
			defer v.Close()
			go func() {
				defer server.Close()
				var req [10]byte
				if _, err := io.ReadFull(server, req[:]); err != nil {
					return
				}
				server.Write(update(0, width, 1))
				if _, err := io.ReadFull(server, req[:]); err != nil {
					return
				}
				// Column 32 arrives twice. Column 64 still holds the old frame.
				server.Write(update(0, 33, 2))
				server.Write(update(32, 32, 3))
				if name == "late_column" {
					server.Write(update(64, 1, 4))
				}
			}()
			first, err := v.Frame(t.Context())
			if err != nil || first.Pix[64*4] != 1 {
				t.Fatal("baseline frame", err)
			}
			got, err := v.Frame(t.Context())
			if name == "missing_column" {
				if !errors.Is(err, io.EOF) || got != nil {
					t.Fatal("incomplete frame accepted or wrong error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for y := 0; y < height; y++ {
				row := got.Pix[y*width*4:]
				if row[0] != 2 || row[32*4] != 3 || row[64*4] != 4 {
					t.Fatalf("row %d missing current pixels", y)
				}
			}
		})
	}
}

func TestRFBViewerHandshakeFrameAndInput(t *testing.T) {
	client, server := net.Pipe()
	inputs := make(chan []byte, 64)
	go rfbServer(t, server, 72, 128, serverPixelFormat, inputs)
	closed := false
	v, e := NewRFBViewer(client, 72, 128, func() { closed = true })
	if e != nil {
		t.Fatal(e)
	}
	f, e := v.Frame(context.Background())
	if e != nil || f.Width != 72 || f.Height != 128 || f.Pix[0] != 170 || f.Pix[len(f.Pix)-4] != 170 {
		t.Fatalf("frame %v %v", e, f != nil)
	}
	if e = v.Tap(context.Background(), 10, 20); e != nil {
		t.Fatal(e)
	}
	down, up := <-inputs, <-inputs
	if down[1] != 1 || up[1] != 0 || binary.BigEndian.Uint16(down[2:4]) != 10 || binary.BigEndian.Uint16(down[4:6]) != 20 {
		t.Fatalf("tap %v %v", down, up)
	}
	if e = v.Swipe(context.Background(), 60, 100, 5, 100); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 8; i++ {
		m := <-inputs
		if i == 7 && (m[1] != 0 || binary.BigEndian.Uint16(m[2:4]) != 5) {
			t.Fatalf("swipe release %v", m)
		}
	}
	if v.Tap(context.Background(), 72, 0) == nil {
		t.Fatal("pointer outside the native display accepted")
	}
	v.Close()
	if !closed {
		t.Fatal("session cleanup not run on close")
	}
}

// An ended run context stops the real viewer before it writes anything: the
// frame request and the first pointer press are never sent. The driver fakes
// model the same refusal.
func TestRFBViewerRefusesEndedContextBeforeWriting(t *testing.T) {
	client, server := net.Pipe()
	inputs := make(chan []byte, 64)
	go rfbServer(t, server, 72, 128, serverPixelFormat, inputs)
	v, e := NewRFBViewer(client, 72, 128, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = v.Frame(ctx); !errors.Is(e, context.Canceled) {
		t.Fatalf("frame under an ended context: %v", e)
	}
	if e = v.Tap(ctx, 10, 20); !errors.Is(e, context.Canceled) {
		t.Fatalf("tap under an ended context: %v", e)
	}
	if e = v.Swipe(ctx, 60, 100, 5, 100); !errors.Is(e, context.Canceled) {
		t.Fatalf("swipe under an ended context: %v", e)
	}
	if e = v.Tap(context.Background(), 11, 21); e != nil {
		t.Fatal(e)
	}
	if down := <-inputs; down[1] != 1 || binary.BigEndian.Uint16(down[2:4]) != 11 {
		t.Fatalf("a refused call sent input before the live tap: %v", down)
	}
}

// pause, which paces the real viewer's gestures and Android polling, ends
// with the context instead of waiting out its duration.
func TestPauseEndsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if e := pause(ctx, time.Hour); !errors.Is(e, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Fatalf("pause under an ended context returned %v after %s", e, time.Since(start))
	}
	if e := pause(context.Background(), time.Millisecond); e != nil {
		t.Fatalf("pause without cancellation returned %v", e)
	}
}

func TestRFBViewerRefusesForeignGeometryAndPixelFormat(t *testing.T) {
	for name, c := range map[string]struct {
		w, h int
		pf   []byte
	}{"geometry": {1280, 800, serverPixelFormat}, "pixel format": {720, 1280, clientPixelFormat}} {
		client, server := net.Pipe()
		go rfbServer(t, server, c.w, c.h, c.pf, make(chan []byte, 1))
		if _, e := NewRFBViewer(client, 720, 1280, nil); e == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestLocateProbeRequiresVisibleSwipeArea(t *testing.T) {
	blank := &Frame{Width: 720, Height: 1280, Pix: make([]byte, 720*1280*4)}
	if _, e := LocateProbe(blank); e == nil {
		t.Fatal("blank frame located as probe")
	}
	if _, e := LocateProbe(&Frame{Width: 10, Height: 10, Pix: make([]byte, 400)}); e == nil {
		t.Fatal("tiny frame accepted")
	}
	if _, _, e := (&Frame{Width: 2, Height: 2, Pix: make([]byte, 3)}).PNG(); e == nil {
		t.Fatal("invalid frame encoded")
	}
}

func TestExposureVerdictFlagsEachViolation(t *testing.T) {
	if bad := ExposureVerdict(goodExposure("m")); len(bad) != 0 {
		t.Fatalf("good evidence rejected: %v", bad)
	}
	dev := fmt.Sprint(androidruntime.ADBDevicePort)
	cases := map[string]func(*Exposure){
		"guest ADB listeners": func(x *Exposure) { x.GuestListeners = "LISTEN 0 1 [::]:" + dev + " [::]:*" },
		"live container ports": func(x *Exposure) {
			x.ContainerPorts = map[string][]androidruntime.PortBinding{androidruntime.ADBContainerPort: {{HostIP: "0.0.0.0", HostPort: dev}}}
		},
		"configured port bindings":  func(x *Exposure) { x.PortBindings = nil },
		"PublishAllPorts":           func(x *Exposure) { x.PublishAllPorts = true },
		"network mode is not":       func(x *Exposure) { x.NetworkMode = "host" },
		"INPUT v6 device":           func(x *Exposure) { x.FirewallInputV6 = "" },
		"DOCKER-USER v4 device":     func(x *Exposure) { x.FirewallDockerUser = "-A DOCKER-USER -j RETURN" },
		"external network interfac": func(x *Exposure) { x.GuestInterfaces = append(x.GuestInterfaces, "eth0") },
		"runtime network mode":      func(x *Exposure) { x.RuntimeNetworkMode = "restricted_ipv4_egress" },
		"not isolated_no_nic":       func(x *Exposure) { x.RuntimeNetworkMode = "" },
		"lacks lo":                  func(x *Exposure) { x.GuestInterfaces = nil },
		"node host listens":         func(x *Exposure) { x.HostListeners += "\nLISTEN 0 1 [::]:" + dev + " [::]:*" },
	}
	for want, mutate := range cases {
		x := goodExposure("m")
		mutate(&x)
		if bad := strings.Join(ExposureVerdict(x), ";"); !strings.Contains(bad, want) {
			t.Errorf("%s not flagged: %q", want, bad)
		}
	}
}

func TestPrivilegeVerdictFlagsEachViolation(t *testing.T) {
	ref := MachineRef{ID: "m", OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("b", 32)}
	good := func() Privilege { return goodPrivilege(ref, strings.Repeat("c", 64)) }
	if bad := PrivilegeVerdict(good()); len(bad) != 0 {
		t.Fatalf("good evidence rejected: %v", bad)
	}
	thread := func(x *Privilege, i int, f func(*PrivilegeThread)) {
		threads := append([]PrivilegeThread{}, x.VMMThreads...)
		f(&threads[i])
		x.VMMThreads = threads
	}
	cases := map[string]func(*Privilege){
		"not verified against the helper ownership":    func(x *Privilege) { x.OwnershipVerified = false },
		"is not a per-VM identity":                     func(x *Privilege) { x.RuntimeUID, x.VMMThreads = 0, nil },
		"runtime UID/GID 70000/65535":                  func(x *Privilege) { x.RuntimeGID = 65535 },
		"not isolated_no_nic":                          func(x *Privilege) { x.RuntimeNetworkMode = "restricted_ipv4_egress" },
		`is "jailer", not the jailed firecracker`:      func(x *Privilege) { x.VMMExe = "jailer" },
		"process 1 is":                                 func(x *Privilege) { x.VMMPID = 1 },
		"is not the operation's helper cgroup":         func(x *Privilege) { x.VMMCgroup = "/system.slice/docker.service" },
		"/persistent/" + ref.OperationID + "\" is not": func(x *Privilege) { x.VMMCgroup = helperCgroup + ref.OperationID },
		"missing host runtime scan":                    func(x *Privilege) { x.HostContainerRuntimes = nil },
		"missing host Android process scan":            func(x *Privilege) { x.HostAndroidProcesses = nil },
		"no VMM thread evidence":                       func(x *Privilege) { x.VMMThreads = nil },
		"thread 1 runs as uid [70000 70000 70000 0]": func(x *Privilege) {
			thread(x, 1, func(t *PrivilegeThread) { t.UID = []string{"70000", "70000", "70000", "0"} })
		},
		"thread 0 runs as uid [70000 70000 70000 70000] gid [80000 0 80000 80000]": func(x *Privilege) {
			thread(x, 0, func(t *PrivilegeThread) { t.GID = []string{"80000", "0", "80000", "80000"} })
		},
		"thread 0 runs as uid [70000 70000 70000]": func(x *Privilege) {
			thread(x, 0, func(t *PrivilegeThread) { t.UID = []string{"70000", "70000", "70000"} })
		},
		`thread 1 seccomp mode "0"`: func(x *Privilege) { thread(x, 1, func(t *PrivilegeThread) { t.Seccomp = "0" }) },
		`thread 0 seccomp mode "1"`: func(x *Privilege) { thread(x, 0, func(t *PrivilegeThread) { t.Seccomp = "1" }) },
		"thread 0 holds capabilities (eff \"0000000000200000\"": func(x *Privilege) {
			thread(x, 0, func(t *PrivilegeThread) { t.CapEff = "0000000000200000" })
		},
		"prm \"000001ffffffffff\"": func(x *Privilege) {
			thread(x, 1, func(t *PrivilegeThread) { t.CapPrm = "000001ffffffffff" })
		},
		`eff ""`:  func(x *Privilege) { thread(x, 0, func(t *PrivilegeThread) { t.CapEff = "" }) },
		`prm "")`: func(x *Privilege) { thread(x, 0, func(t *PrivilegeThread) { t.CapPrm = "" }) },
		"holds [{4242 firecracker} {77 socat}], not only the VMM": func(x *Privilege) {
			x.HelperCgroupMembers = append(x.HelperCgroupMembers, CgroupMember{77, "socat"})
		},
		"holds [], not only":                               func(x *Privilege) { x.HelperCgroupMembers = nil },
		"holds [{4243 firecracker}]":                       func(x *Privilege) { x.HelperCgroupMembers = []CgroupMember{{4243, "firecracker"}} },
		"holds [{4242 jailer}]":                            func(x *Privilege) { x.HelperCgroupMembers = []CgroupMember{{4242, "jailer"}} },
		"runs a container runtime: 9 /usr/bin/containerd":  func(x *Privilege) { x.HostContainerRuntimes = []string{"9 /usr/bin/containerd"} },
		"names the Android container: 10 shim":             func(x *Privilege) { x.HostAndroidProcesses = []string{"10 shim"} },
		"does not report the privileged Android container": func(x *Privilege) { x.GuestContainerPrivileged = false },
		"no in-guest evidence":                             func(x *Privilege) { x.GuestContainerID = "" },
		"privileged Android container (no":                 func(x *Privilege) { x.GuestContainerID = strings.Repeat("C", 64) },
	}
	for want, mutate := range cases {
		x := good()
		mutate(&x)
		if bad := strings.Join(PrivilegeVerdict(x), ";"); !strings.Contains(bad, want) {
			t.Errorf("%s not flagged: %q", want, bad)
		}
	}
	x := good()
	x.CurrentOperation = "short"
	x.VMMCgroup = helperCgroup + "short"
	if bad := strings.Join(PrivilegeVerdict(x), ";"); !strings.Contains(bad, "helper cgroup") {
		t.Errorf("malformed operation not flagged: %q", bad)
	}
}

func TestExternalObserverPrivilegeEnvelope(t *testing.T) {
	ref := MachineRef{ID: "m1", OperationID: strings.Repeat("a", 32), CurrentOperationID: strings.Repeat("b", 32)}
	body := func(over string) string {
		return `{"version":1,"verb":"privilege","machine_id":"m1","owner_operation":"` + ref.OperationID + `","current_operation":"` + ref.CurrentOperationID + `","runtime_uid":70000,"runtime_gid":80000,"runtime_network_mode":"isolated_no_nic","ownership_verified":true,"vmm_pid":42,"vmm_exe":"firecracker","vmm_cgroup":"x","vmm_threads":[],"helper_cgroup_members":[],"host_container_runtimes":[],"host_android_processes":[],"guest_container_id":"` + strings.Repeat("c", 64) + `","guest_container_privileged":false,"startup":{"binding_sha256":"` + strings.Repeat("d", 64) + `","before_bytes":65536,"after_bytes":8192}` + over + `}`
	}
	ok := observerScript(t, `test "$1 $2 $3 $5 $7" = "privilege --machine m1 `+ref.OperationID+` `+ref.CurrentOperationID+`" || exit 9; echo '`+body("")+`'`)
	if r, e := ok.Privilege(context.Background(), ref); e != nil || r.VMMPID != 42 || r.RuntimeUID != 70000 {
		t.Fatal(r, e)
	}
	for name, script := range map[string]string{
		"unknown field":    `echo '` + body(`,"extra":1`) + `'`,
		"foreign machine":  `echo '` + strings.Replace(body(""), `"m1"`, `"m2"`, 1) + `'`,
		"foreign owner":    `echo '` + strings.Replace(body(""), ref.OperationID, strings.Repeat("c", 32), 1) + `'`,
		"foreign current":  `echo '` + strings.Replace(body(""), ref.CurrentOperationID, strings.Repeat("c", 32), 1) + `'`,
		"wrong verb":       `echo '` + strings.Replace(body(""), `"privilege"`, `"identity"`, 1) + `'`,
		"missing count":    `echo '` + strings.Replace(body(""), `"before_bytes":65536,`, "", 1) + `'`,
		"duplicate count":  `echo '` + strings.Replace(body(""), `"after_bytes":8192`, `"after_bytes":0,"after_bytes":8192`, 1) + `'`,
		"count overflow":   `echo '` + strings.Replace(body(""), "65536", "65537", 1) + `'`,
		"null count":       `echo '` + strings.Replace(body(""), "8192", "null", 1) + `'`,
		"alias":            `echo '` + strings.Replace(body(""), "before_bytes", "BEFORE_BYTES", 1) + `'`,
		"duplicate sample": `echo '` + body(`,"startup":{}`) + `'`,
		"wrong version":    `echo '` + strings.Replace(body(""), `"version":1`, `"version":2`, 1) + `'`,
		"observer refused": `echo refused >&2; exit 3`,
	} {
		if _, e := observerScript(t, script).Privilege(context.Background(), ref); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func observerScript(t *testing.T, body string) ExternalObserver {
	t.Helper()
	p := filepath.Join(t.TempDir(), "observer")
	if e := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0700); e != nil {
		t.Fatal(e)
	}
	return ExternalObserver{Path: p}
}

func TestExternalObserverIdentitySSHHostKeys(t *testing.T) {
	ref := MachineRef{ID: "m1", OperationID: "o", CurrentOperationID: "c"}
	const field = `,"ssh_host_keys_sha256":`
	digest := strings.Repeat("a", 64)
	// Same keys and order as the independently pinned Python observer.
	prefix := `{"version":1,"verb":"identity","machine_id":"m1","android_data_inode":1234,"os_machine_id_sha256":"` + digest + `","hostname_sha256":"` + digest + `"`
	suffix := `,"android_id_sha256":"` + digest + `","adb_keys_sha256":"","container_id":"` + digest + `","owner_operation":"o","current_operation":"c"}`
	for _, tc := range []struct {
		name, fields, want string
		valid              bool
	}{
		{"confirmed absent", field + `""`, "", true},
		{"present", field + `"` + digest + `"`, digest, true},
		{"missing", "", "", false},
		{"null", field + "null", "", false},
		{"non-string", field + "false", "", false},
		{"short", field + `"abc"`, "", false},
		{"non-hex", field + `"` + strings.Repeat("g", 64) + `"`, "", false},
		{"uppercase", field + `"` + strings.ToUpper(digest) + `"`, "", false},
		{"alias", strings.ToUpper(field) + `""`, "", false},
		{"duplicate", field + `"` + digest + `"` + field + `""`, "", false},
		{"mixed alias", field + `""` + strings.ToUpper(field) + `""`, "", false},
		{"unknown", field + `"","extra":false`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := observerScript(t, "printf '%s' '"+prefix+tc.fields+suffix+"'")
			got, err := o.Identity(t.Context(), ref)
			if (err == nil) != tc.valid || got.SSHHostKeys != tc.want {
				t.Fatalf("unexpected SSH host key evidence, err=%v", err)
			}
		})
	}
	for _, field := range []string{"android_id_sha256", "os_machine_id_sha256", "hostname_sha256", "adb_keys_sha256", "container_id"} {
		raw := prefix + `,"ssh_host_keys_sha256":""` + suffix
		bad := strings.Replace(raw, `"`+field+`":"`, `"`+field+`":"z`, 1)
		if _, err := observerScript(t, "printf '%s' '"+bad+"'").Identity(t.Context(), ref); err == nil {
			t.Errorf("accepted malformed %s", field)
		}
	}
}

func TestExternalObserverStrictEnvelope(t *testing.T) {
	ref := MachineRef{ID: "m1", OperationID: "o", CurrentOperationID: "c"}
	ok := observerScript(t, `test "$1 $2 $3 $5 $7" = "readiness --machine m1 o c" || exit 9; echo '{"version":1,"verb":"readiness","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"binder","guest_boot_id":"","container_id":""}'`)
	if r, e := ok.Readiness(context.Background(), ref); e != nil || r.Stage != "binder" {
		t.Fatal(r, e)
	}
	for name, body := range map[string]string{
		"unknown field": `echo '{"version":1,"verb":"readiness","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"ready","guest_boot_id":"","container_id":"","extra":1}'`,
		"trailing data": `echo '{"version":1,"verb":"readiness","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"ready","guest_boot_id":"","container_id":""} {}'`,
		"foreign":       `echo '{"version":1,"verb":"readiness","machine_id":"m2","owner_operation":"o","current_operation":"c","stage":"ready","guest_boot_id":"","container_id":""}'`,
		"unknown stage": `echo '{"version":1,"verb":"readiness","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"booting","guest_boot_id":"","container_id":""}'`,
		"nonzero exit":  `echo refused >&2; exit 3`,
		"oversized":     `head -c 600000 /dev/zero | tr '\0' x`,
		"wrong verb":    `echo '{"version":1,"verb":"clock","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"ready","guest_boot_id":"","container_id":""}'`,
		"wrong version": `echo '{"version":2,"verb":"readiness","machine_id":"m1","owner_operation":"o","current_operation":"c","stage":"ready","guest_boot_id":"","container_id":""}'`,
		"not an object": `echo '[]'`,
		"empty output":  `true`,
	} {
		if _, e := observerScript(t, body).Readiness(context.Background(), ref); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	leaks := observerScript(t, `test "$*" = "leaks --operation a --operation b" || exit 9; echo '{"version":1,"verb":"leaks","operations":["a","b"],"live_processes":[],"work_paths":[],"cgroups":[],"namespaces":[],"host_adb_listeners":[]}'`)
	if l, e := leaks.Leaks(context.Background(), []string{"a", "b"}); e != nil || !l.Empty() {
		t.Fatal(l, e)
	}
	merged := observerScript(t, `echo '{"version":1,"verb":"leaks","operations":["a,b"],"live_processes":[],"work_paths":[],"cgroups":[],"namespaces":[],"host_adb_listeners":[]}'`)
	if _, e := merged.Leaks(context.Background(), []string{"a", "b"}); e == nil {
		t.Fatal("one merged operation accepted for two runtime scans")
	}
	cpu := observerScript(t, `test "$*" = "cpu --machine m1 --owner-operation o --current-operation c" || exit 9; echo '{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":9}'`)
	if s, e := cpu.CPU(context.Background(), ref); e != nil || s.UsageUSec != 7 || s.HostMonotonicNS != 9 {
		t.Fatal(s, e)
	}
	for name, body := range map[string]string{
		"wrong service":   `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/other.service/persistent/c","usage_usec":7,"host_monotonic_ns":9}`,
		"foreign cgroup":  `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/o","usage_usec":7,"host_monotonic_ns":9}`,
		"suffix only":     `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/persistent/xc","usage_usec":7,"host_monotonic_ns":9}`,
		"negative usage":  `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":-1,"host_monotonic_ns":9}`,
		"no clock":        `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":0}`,
		"foreign machine": `{"version":1,"verb":"cpu","machine_id":"m2","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":9}`,
		"wrong verb":      `{"version":1,"verb":"clock","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":9}`,
		"wrong version":   `{"version":2,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":9}`,
		"unknown field":   `{"version":1,"verb":"cpu","machine_id":"m1","cgroup":"/system.slice/shapebox-helper.service/persistent/c","usage_usec":7,"host_monotonic_ns":9,"x":1}`,
	} {
		if s, e := observerScript(t, "echo '"+body+"'").CPU(context.Background(), ref); e == nil {
			t.Errorf("cpu %s accepted: %+v", name, s)
		}
	}
	for _, fields := range []string{
		`"host_before_unix_ms":1010,"guest_unix_s":1,"host_after_unix_ms":1005`,
		`"host_before_unix_ms":1000,"host_after_unix_ms":1010`,
		`"guest_unix_s":1,"host_after_unix_ms":1010`,
		`"host_before_unix_ms":1000,"guest_unix_s":1`,
		`"host_before_unix_ms":1000,"guest_unix_s":2305843009213693953,"host_after_unix_ms":1010`,
	} {
		clock := observerScript(t, `echo '{"version":1,"verb":"clock","machine_id":"m1","owner_operation":"o","current_operation":"c",`+fields+`}'`)
		if _, e := clock.Clock(context.Background(), ref); e == nil {
			t.Errorf("invalid clock evidence accepted: %s", fields)
		}
	}
	clock := observerScript(t, `echo '{"version":1,"verb":"clock","machine_id":"m1","owner_operation":"o","current_operation":"c","host_before_unix_ms":1000,"guest_unix_s":1,"host_after_unix_ms":1000}'`)
	if _, e := clock.Clock(context.Background(), ref); e != nil {
		t.Fatal(e)
	}
}

func TestOutcomeRequiresExactGuestRefusal(t *testing.T) {
	op, machine, command := hexN(1, 32), hexN(2, 32), hexN(3, 64)
	b := androidops.Binding{Version: 2, GuestBootID: "00000001-0000-0000-0000-000000000001",
		AgentEpoch: hexN(4, 32), ProfileSHA256: hexN(5, 64), ContainerID: hexN(6, 64), ContainerEpoch: hexN(7, 64)}
	q := AndroidRequest{Action: "text", Binding: &b, Text: "acceptance", DisplayEpoch: hexN(8, 32)}
	a := ClientAPI{Project: hexN(9, 32)}
	check := func(req AndroidRequest, x guestexec.Result) bool {
		r := machines.ExecRecord{ID: op, ProjectID: a.Project, MachineID: machine, CommandSHA256: command, Status: "completed", Result: &x}
		o := a.outcome(AndroidOutcome{OperationID: op, Status: r.Status}, r, machine, req)
		return o.Refused
	}
	one, two := 1, 2
	valid := guestexec.Result{Version: 1, ExecID: op, CommandSHA256: command, Status: "completed", ExitCode: &one}
	if refusedOutcome(AndroidOutcome{Status: "rejected_at_admission", OperationID: op, Refused: true}, nil) ||
		refusedOutcome(AndroidOutcome{Status: "completed", Refused: true}, nil) {
		t.Fatal("credited refusal without a completed, identified operation")
	}
	if !check(q, valid) {
		t.Fatal("lost explicit no-editor refusal")
	}
	if check(AndroidRequest{Action: "list", Binding: &b}, valid) || check(AndroidRequest{Action: "text"}, valid) {
		t.Fatal("credited an unrelated or invalid request")
	}
	for name, mutate := range map[string]func(*guestexec.Result){
		"other exit":   func(x *guestexec.Result) { x.ExitCode = &two },
		"missing exit": func(x *guestexec.Result) { x.ExitCode = nil },
		"stdout":       func(x *guestexec.Result) { x.Stdout = []byte(" ") },
		"stderr":       func(x *guestexec.Result) { x.Stderr = []byte("\n") },
		"error":        func(x *guestexec.Result) { x.ErrorCode = "busy" },
		"timeout":      func(x *guestexec.Result) { x.TimedOut = true },
		"canceled":     func(x *guestexec.Result) { x.Canceled = true },
		"truncated":    func(x *guestexec.Result) { x.Truncated = true },
		"version":      func(x *guestexec.Result) { x.Version = 0 },
		"command":      func(x *guestexec.Result) { x.CommandSHA256 = hexN(10, 64) },
	} {
		x := valid
		mutate(&x)
		if check(q, x) {
			t.Errorf("%s counted as a guest refusal", name)
		}
	}
}

func TestOutcomeValidatesTypedResultAgainstExactRequest(t *testing.T) {
	op := strings.Repeat("a", 32)
	machine := strings.Repeat("d", 32)
	b := androidops.Binding{Version: 2, GuestBootID: "00000001-0000-0000-0000-000000000001", AgentEpoch: strings.Repeat("e", 32), ProfileSHA256: strings.Repeat("f", 64), ContainerID: strings.Repeat("c", 64), ContainerEpoch: strings.Repeat("b", 64)}
	q := AndroidRequest{Action: "list", Binding: &b}
	stdout, _ := json.Marshal(androidops.Result{Version: 1, OperationID: op, DeviceID: machine, Action: "list", Binding: b, Packages: []string{ProbePackage}})
	zero, one := 0, 1
	record := func(status string, code *int, out []byte) machines.ExecRecord {
		return machines.ExecRecord{ID: op, MachineID: machine, Status: status, Result: &guestexec.Result{ExecID: op, Status: status, ExitCode: code, Stdout: out, Stderr: []byte("denied\n")}}
	}
	a := ClientAPI{}
	if o := a.outcome(AndroidOutcome{OperationID: op}, record("completed", &zero, stdout), machine, q); o.Result == nil || o.Result.Packages[0] != ProbePackage {
		t.Fatalf("valid result rejected: %+v", o)
	}
	if o := a.outcome(AndroidOutcome{OperationID: op}, record("completed", &one, stdout), machine, q); o.Result != nil || o.Refused || !strings.Contains(o.Detail, "exit=1") {
		t.Fatalf("credited failed list or lost its diagnostic: %+v", o)
	}
	if o := a.outcome(AndroidOutcome{OperationID: op}, record("unknown", &zero, stdout), machine, q); o.Result != nil || o.Refused {
		t.Fatal("unknown status accepted or counted as a refusal")
	}
	if o := a.outcome(AndroidOutcome{OperationID: op}, record("unknown", &one, stdout), machine, q); o.Refused {
		t.Fatal("unknown operation counted as a refusal")
	}
	for name, mutate := range map[string]func(*machines.ExecRecord){
		"wrong project":   func(r *machines.ExecRecord) { r.ProjectID = strings.Repeat("a", 32) },
		"wrong command":   func(r *machines.ExecRecord) { r.Result.CommandSHA256 = strings.Repeat("d", 64) },
		"wrong operation": func(r *machines.ExecRecord) { r.ID = strings.Repeat("b", 32) },
		"wrong machine":   func(r *machines.ExecRecord) { r.MachineID = strings.Repeat("c", 32) },
		"wrong result":    func(r *machines.ExecRecord) { r.Result.ExecID = strings.Repeat("c", 32) },
		"unknown result":  func(r *machines.ExecRecord) { r.Result.Status = "unknown" },
	} {
		for _, code := range []*int{&zero, &one} {
			r := record("completed", code, stdout)
			mutate(&r)
			if o := a.outcome(AndroidOutcome{OperationID: op}, r, machine, q); o.Refused || o.Result != nil {
				t.Errorf("%s credited at exit %d", name, *code)
			}
		}
	}
	timedOut := record("completed", &one, nil)
	timedOut.Result.TimedOut = true
	if o := a.outcome(AndroidOutcome{OperationID: op}, timedOut, machine, q); o.Refused {
		t.Fatal("timed-out command counted as a refusal")
	}
	if o := a.outcome(AndroidOutcome{OperationID: op}, machines.ExecRecord{ID: op, Status: "completed"}, machine, q); o.Refused || o.Result != nil {
		t.Fatal("result-less record counted as a refusal")
	}
	other := b
	other.ContainerEpoch = strings.Repeat("0", 64)
	foreign, _ := json.Marshal(androidops.Result{Version: 1, OperationID: op, DeviceID: machine, Action: "list", Binding: other})
	if o := a.outcome(AndroidOutcome{OperationID: op}, record("completed", &zero, foreign), machine, q); o.Result != nil || o.Refused || o.Status != "invalid_result" {
		t.Fatalf("stale incarnation accepted: %+v", o)
	}
}

func TestLeakVerdictRequiresEveryScan(t *testing.T) {
	for _, name := range []string{"live_processes", "work_paths", "cgroups", "namespaces", "host_adb_listeners"} {
		var report Leaks
		raw := `{"live_processes":[],"work_paths":[],"cgroups":[],"namespaces":[],"host_adb_listeners":[]}`
		if err := json.Unmarshal([]byte(strings.Replace(raw, `"`+name+`":[]`, `"`+name+`":null`, 1)), &report); err != nil {
			t.Fatal(err)
		}
		if report.Empty() {
			t.Errorf("credited a missing %s scan as clean", name)
		}
	}
}

func TestExposureRequiresNonLoopbackDropsOnTheExpectedChain(t *testing.T) {
	for name, replace := range map[string][2]string{
		"wrong chain":        {"-A INPUT", "-A FORWARD"},
		"loopback only":      {"! -i lo", "-i lo"},
		"wrong interface":    {"! -i lo", "! -i eth0"},
		"conditional source": {"-p tcp", "-s 192.0.2.1 -p tcp"},
		"preceding return":   {"-A INPUT", "-A INPUT -j RETURN\n-A INPUT"},
	} {
		x := goodExposure("m")
		x.FirewallInputV4 = strings.ReplaceAll(x.FirewallInputV4, replace[0], replace[1])
		if bad := ExposureVerdict(x); len(bad) == 0 {
			t.Errorf("credited %s as confinement", name)
		}
	}
}

func TestExternalObserverHostListeners(t *testing.T) {
	ref := MachineRef{ID: "m1", OperationID: "o", CurrentOperationID: "c"}
	x := goodExposure(ref.ID)
	x.RuntimeOperations = RuntimeOperations{ref.OperationID, ref.CurrentOperationID}
	x.HostListeners = ""
	raw, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	const field = `,"host_listeners":""`
	if !strings.Contains(string(raw), field) {
		t.Fatal("missing host listener fixture")
	}
	for _, tc := range []struct {
		name, replacement string
	}{
		{"guest_duplicate", field + `,"guest_listeners":""`},
		{"guest_alias", field + `,"GUEST_LISTENERS":""`},
		{"missing", ""},
		{"null", `,"host_listeners":null`},
		{"wrong_type", `,"host_listeners":[]`},
		{"duplicate", field + field},
		{"case_alias", field + `,"HOST_LISTENERS":""`},
		{"malformed", `,"host_listeners":"truncated"`},
		{"empty", field},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(string(raw), field, tc.replacement, 1)
			got, err := observerScript(t, "printf '%s' '"+body+"'").Exposure(t.Context(), ref)
			if tc.name == "empty" {
				if err != nil || got.HostListeners != "" || len(ExposureVerdict(got)) != 0 {
					t.Fatal("explicit empty evidence refused", err)
				}
			} else if err == nil {
				t.Fatal("accepted invalid host listener evidence")
			}
		})
	}
}

func TestHostListenerRows(t *testing.T) {
	const row = "LISTEN 0 128 127.0.0.1:22 0.0.0.0:*"
	x := goodExposure("m")
	for _, raw := range []string{
		"", row + "\n", row + "\n LISTEN\t1 32 *:443 *:*  ",
		"LISTEN 0 5 127.0.0.1%lo:8443 0.0.0.0:65535",
		"LISTEN 0 5 [fe80::1%eth0]:443 [::]:*",
		"LISTEN 0 5 [fe80::1]%eth0:443 [::]:*",
	} {
		x.HostListeners = raw
		if bad := ExposureVerdict(x); len(bad) != 0 {
			t.Errorf("rejected %q: %v", raw, bad)
		}
	}
	for _, raw := range []string{
		" ", "\n", row + "\n\n", row + "\ntruncated", "LISTEN 0 1 *:22", row + " extra",
		"CLOSED 0 1 *:22 *:*", "LISTEN -1 0 *:22 *:*", "LISTEN 0 ١ *:22 *:*",
		"LISTEN 0 1 ::1:22 *:*", "LISTEN 0 1 localhost:22 *:*", "LISTEN 0 1 *:0 *:*", "LISTEN 0 1 *:65536 *:*",
		"LISTEN 0 1 *:+22 *:*", "LISTEN 0 1 *:* *:*", "LISTEN 0 1 *:22 *:0",
		"LISTEN 0 1 *:22 malformed", "LISTEN 0 1 [[::]]:22 *:*", "LISTEN 0 1 [::%]:22 *:*",
		"LISTEN 0 1 [127.0.0.1]:22 *:*", "LISTEN 0 1 *:22\u00a0*:*",
	} {
		x.HostListeners = raw
		if bad := ExposureVerdict(x); len(bad) != 1 || bad[0] != "invalid node host listener evidence" {
			t.Errorf("unexpected verdict for %q: %v", raw, bad)
		}
	}
	for _, port := range []int{androidruntime.ADBDevicePort, androidruntime.ADBServerPort} {
		x.HostListeners = fmt.Sprintf("%s\nLISTEN 0 10 *:0%d *:*\n", row, port)
		if bad := ExposureVerdict(x); len(bad) != 1 || !strings.Contains(bad[0], "node host listens") {
			t.Errorf("missed host listener on %d: %v", port, bad)
		}
	}
}

func TestExternalObserverCaptureBounds(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		valid        bool
	}{
		{"exact", `printf '{}%524286s' ''`, true},
		{"overflow", `printf '{}%524287s' ''`, false},
		{"warning", `printf '{}'; printf private >&2`, false},
		{"failure", `printf private >&2; exit 1`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := observerScript(t, tc.script).run(t.Context(), &struct{}{}, "exposure")
			if (err == nil) != tc.valid || (err != nil && strings.Contains(err.Error(), "private")) {
				t.Fatal("unexpected observer status or disclosed diagnostic")
			}
		})
	}
}
