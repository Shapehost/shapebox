package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func fixture(t *testing.T) request {
	t.Helper()
	return profileFixture(t, false)
}

func profileFixture(t *testing.T, retry bool) request {
	t.Helper()
	return initrdFixture(t, retry, strings.Repeat("a", 64))
}

func initrdFixture(t *testing.T, retry bool, initrdSHA string) request {
	t.Helper()
	g := transitiontest.QualificationLane()
	g.ResourceEnvelope = nil
	g.Kernel = "6.8.0-155-generic #155-Ubuntu SMP"
	shape := hostruntime.AndroidRuntimeShape()
	g.RuntimeProfile = &shape
	g.RuntimeProfileSHA256 = shape.SHA256()
	g.Artifacts.Kernel = hostruntime.AndroidKernelSHA256
	g.Artifacts.Initrd = initrdSHA
	g.WorkspaceDevice = 111
	g.FilesystemType = 0x58465342
	g.WorkspaceFilesystemUUID = "12121212-1212-1212-1212-121212121212"
	a := g.Artifacts
	artifact := func(name, digest string) hostruntime.Artifact {
		return hostruntime.Artifact{Path: "/var/lib/shapebox/inputs/" + name, SHA256: digest}
	}
	initrd := artifact("initrd", a.Initrd)
	profile := hostruntime.Profile{
		Version: 1, UID: 61001, GID: 61001, RestrictedNetwork: true, QualificationAllowProbeRetry: retry,
		Workspace: "/var/lib/shapebox/workspace", CgroupRoot: "/sys/fs/cgroup/system.slice/shapebox-helper.service",
		RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), Initrd: &initrd,
		Firecracker: artifact("firecracker", a.Firecracker), Jailer: artifact("jailer", a.Jailer),
		Kernel: artifact("kernel", a.Kernel), RootFS: artifact("rootfs", a.RootFS), DataDisk: artifact("data_disk", a.DataDisk),
		AndroidBoot: &hostruntime.AndroidBootProfile{Version: 1, GuestProfileSHA256: hostruntime.AndroidGuestProfileSHA256(), KernelSHA256: a.Kernel, RootFSSHA256: a.RootFS, DataDiskSHA256: a.DataDisk},
	}
	// Compute the expected wire image independently of the production helper.
	lane := profile
	lane.Workspace += "/qualification"
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	g.ProfileSHA256 = marshaledDigest(t, lane)
	r := transitiontest.QualificationReceipt(g, strings.Repeat("b", 32))
	start := transitiontest.QualificationAt.UnixMicro()
	node := strings.Repeat("a", 32)
	return request{
		Expected: expected{HostKernelRelease: "6.8.0-155-generic", Profile: profile, Node: node, Machine: g.MachineIDHash, Boot: g.BootID, Filesystem: g.WorkspaceFilesystemUUID, Device: g.WorkspaceDevice, Artifacts: *g.Artifacts, From: start - 1, Until: start + 300000000},
		Capture: capture{Node: node, Pool: "lab-android", Current: true, Active: true, Qualification: r.OperationID, Epoch: 1, Generation: r.GenerationSHA256,
			Observed: start + 10000000, Heartbeat: start + 4000000, Deadline: start + 905000000, Challenge: r.OperationID, Owner: node, ChallengeEpoch: 1, ChallengeGeneration: r.GenerationSHA256,
			Issued: start, Expires: start + 300000000, Accepted: start + 5000000, ValidUntil: start + 905000000, ReceiptSHA: marshaledDigest(t, r), Receipt: r},
	}
}

func marshaledDigest(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestQualificationProfile(t *testing.T) {
	for _, retry := range []bool{false, true} {
		in := profileFixture(t, retry)
		if !valid(in.Expected, in.Capture) {
			t.Fatalf("refused matching retry=%t", retry)
		}
		for name, change := range map[string]func(*hostruntime.Profile){
			"workspace": func(p *hostruntime.Profile) { p.Workspace += "/foreign" },
			"retry":     func(p *hostruntime.Profile) { p.QualificationAllowProbeRetry = !retry },
			"path":      func(p *hostruntime.Profile) { p.DataDisk.Path += "-other" },
		} {
			p := in.Expected
			change(&p.Profile)
			if valid(p, in.Capture) {
				t.Fatalf("ignored %s change", name)
			}
		}

		// Even self-consistent evidence cannot report an unapproved retry.
		n := in.Capture.Receipt.Evidence.Network
		counters := map[string]uint64{}
		for _, key := range hostruntime.AllowProbeRetryCounterKeys() {
			counters[key] = 0
			if name, ok := strings.CutPrefix(key, "ns/"); ok {
				n.Counters[name]++
			}
		}
		n.AllowRetry = &hostruntime.AllowProbeRetry{Stage: "dns-allow", BackoffMS: 1000, CountersBaseline: counters, CountersAtRetry: counters, Attempts: []hostruntime.AllowProbeAttempt{{ExitCode: 1}, {Passed: true}}}
		in.Capture.Receipt.CompletedAt = in.Capture.Receipt.StartedAt.Add(2 * time.Second)
		in.Capture.ReceiptSHA = marshaledDigest(t, in.Capture.Receipt)
		if !in.Capture.Receipt.ValidQualificationEvidence() || valid(in.Expected, in.Capture) != retry {
			t.Fatalf("incorrect retry evidence decision for retry=%t", retry)
		}
	}
}

func rehashQualification(t *testing.T, c *capture) {
	t.Helper()
	c.Receipt = transitiontest.QualificationReceipt(*c.Receipt.HostGeneration, c.Challenge)
	c.Generation = c.Receipt.GenerationSHA256
	c.ChallengeGeneration = c.Generation
	c.ReceiptSHA = marshaledDigest(t, c.Receipt)
}

func resourceFixture(t *testing.T) request {
	t.Helper()
	return withResources(t, fixture(t))
}

func withResources(t *testing.T, in request) request {
	t.Helper()
	e := transitiontest.QualificationLane().ResourceEnvelope
	// The managed campaign reserves two machines and two checkpoint stores
	// in addition to the qualification lane.
	shape := hostruntime.AndroidRuntimeShape()
	checkpoint := 3 * (shape.MemoryMiB + shape.DiskMiB + 64)
	e.HostTotalBytes = 32 << 30
	e.Policy.Host.RuntimeBudgetBytes = 20 << 30
	e.QualificationReserve = &hostruntime.QualificationReserve{
		VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB + shape.OverheadMiB,
		DiskMiB: shape.DiskMiB + shape.SnapshotMiB,
	}
	e.Fleet.VCPUs = 2 * shape.VCPUs
	e.Fleet.MemoryMiB = 2 * e.QualificationReserve.MemoryMiB
	e.Fleet.DiskMiB = 2 * (e.QualificationReserve.DiskMiB + checkpoint)
	in.Expected.Resources = &expectedResources{
		Policy: e.Policy, Fleet: e.Fleet, HostTotalBytes: e.HostTotalBytes,
		QualificationReserve: *e.QualificationReserve,
	}
	in.Capture.Receipt.HostGeneration.ResourceEnvelope = e
	rehashQualification(t, &in.Capture)
	return in
}

func TestQualificationResources(t *testing.T) {
	for name, makeInput := range map[string]func(*testing.T) request{"enabled": resourceFixture, "disabled": fixture} {
		t.Run(name, func(t *testing.T) {
			in := makeInput(t)
			var out bytes.Buffer
			if !verify(bytes.NewReader(payload(t, in)), &out) || out.String() != in.Capture.ReceiptSHA+"\n" {
				t.Fatal("matching resource configuration refused")
			}
		})
	}
	// Recompute the generation, challenge binding and receipt digest after
	// each change. These captures remain coherent on their own.
	for name, change := range map[string]func(*hostruntime.ResourceEnvelope){
		"policy":              func(e *hostruntime.ResourceEnvelope) { e.Policy.Host.SystemReserveBytes += 1 << 20 },
		"host_total":          func(e *hostruntime.ResourceEnvelope) { e.HostTotalBytes -= 1 << 20 },
		"fleet":               func(e *hostruntime.ResourceEnvelope) { e.Fleet.UIDBase++ },
		"capacity":            func(e *hostruntime.ResourceEnvelope) { e.Fleet.MemoryMiB++ },
		"reserve":             func(e *hostruntime.ResourceEnvelope) { e.QualificationReserve.DiskMiB++ },
		"missing_reserve":     func(e *hostruntime.ResourceEnvelope) { e.QualificationReserve = nil },
		"missing_envelope":    nil,
		"unexpected_envelope": nil,
	} {
		t.Run(name, func(t *testing.T) {
			in := resourceFixture(t)
			g := in.Capture.Receipt.HostGeneration
			switch name {
			case "missing_envelope":
				g.ResourceEnvelope = nil
			case "unexpected_envelope":
				in.Expected.Resources = nil
			default:
				change(g.ResourceEnvelope)
			}
			rehashQualification(t, &in.Capture)
			var out bytes.Buffer
			if !in.Capture.Receipt.ValidQualificationEvidence() || verify(bytes.NewReader(payload(t, in)), &out) || out.Len() != 0 {
				t.Fatal("wrong resource binding decision")
			}
		})
	}
}

func TestRehashedHostKernel(t *testing.T) {
	for _, kernel := range []string{
		"6.8.0-156-generic #156-Ubuntu SMP",
		"6.8.0-155-generic-extra #155-Ubuntu SMP",
		"6.8.0-155-generic",
		"6.8.0-155-generic   ",
	} {
		in := fixture(t)
		c := &in.Capture
		c.Receipt.HostGeneration.Kernel = kernel
		rehashQualification(t, c)
		var out bytes.Buffer
		if !c.Receipt.ValidQualificationEvidence() || verify(bytes.NewReader(payload(t, in)), &out) || out.Len() != 0 {
			t.Errorf("wrong host kernel decision for %q", kernel)
		}
	}
}

func TestRehashedForeignSmoke(t *testing.T) {
	for _, which := range []string{"fleet-base", "uid"} {
		in := fixture(t)
		r := &in.Capture.Receipt
		if which == "fleet-base" {
			r.HostGeneration.ProfileSHA256 = marshaledDigest(t, in.Expected.Profile)
			*r = transitiontest.QualificationReceipt(*r.HostGeneration, in.Capture.Challenge)
			in.Capture.Generation = r.GenerationSHA256
			in.Capture.ChallengeGeneration = r.GenerationSHA256
		} else {
			r.Evidence.RuntimeUID++
		}
		in.Capture.ReceiptSHA = marshaledDigest(t, r)
		if !r.ValidQualificationEvidence() || valid(in.Expected, in.Capture) {
			t.Fatalf("wrong binding for %s", which)
		}
	}
}

func payload(t *testing.T, in request) []byte {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var data any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&data); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReviewDatabaseTimestampRange(t *testing.T) {
	// All intervals still agree when the entire observation is shifted.
	for _, extra := range []int64{0, 1} {
		c := fixture(t).Capture
		shift := 253402300799999999 + extra - c.ValidUntil
		for _, instant := range []*int64{&c.Issued, &c.Expires, &c.Heartbeat, &c.Observed, &c.Accepted, &c.Deadline, &c.ValidUntil} {
			*instant += shift
		}
		if validClockSamples(c) != (extra == 0) {
			t.Errorf("wrong result for valid_until %d", c.ValidUntil)
		}
	}
}

func TestReviewClockSamples(t *testing.T) {
	for _, delta := range []int64{-1_000_001, -1_000_000, 1_000_000, 1_000_001, 1 << 60} {
		for _, field := range []string{"challenge", "qualification"} {
			in := fixture(t)
			c := &in.Capture
			if field == "challenge" {
				c.Expires += delta
			} else {
				c.Deadline += delta
				c.ValidUntil += delta
			}
			want := delta >= -1_000_000 && delta <= 1_000_000
			if valid(in.Expected, *c) != want {
				t.Errorf("%s offset %d us: want valid=%t", field, delta, want)
			}
		}
	}
}

func TestReview(t *testing.T) {
	good := fixture(t)
	var out bytes.Buffer
	if !verify(bytes.NewReader(payload(t, good)), &out) || out.String() != good.Capture.ReceiptSHA+"\n" {
		t.Fatal("valid snapshot refused or private contents emitted")
	}
	for name, change := range map[string]func(*capture){
		"old":                func(c *capture) { c.Current = false },
		"retired":            func(c *capture) { c.Active = false },
		"wrong-pool":         func(c *capture) { c.Pool = "lab" },
		"foreign-node":       func(c *capture) { c.Node = c.Challenge },
		"foreign-receipt":    func(c *capture) { c.Owner = c.Challenge },
		"old-challenge":      func(c *capture) { c.Qualification = c.Node },
		"epoch":              func(c *capture) { c.ChallengeEpoch++ },
		"generation":         func(c *capture) { c.Generation = c.ReceiptSHA },
		"old-generation":     func(c *capture) { c.ChallengeGeneration = c.ReceiptSHA },
		"tamper":             func(c *capture) { c.ReceiptSHA = c.Generation },
		"stale":              func(c *capture) { c.Heartbeat = c.Observed - 120000000 },
		"future":             func(c *capture) { c.Heartbeat = c.Observed + 1 },
		"expired":            func(c *capture) { c.ValidUntil = c.Observed; c.Deadline = c.ValidUntil },
		"deadline":           func(c *capture) { c.Deadline++ },
		"issued":             func(c *capture) { c.Issued = c.Receipt.CompletedAt.UnixMicro() },
		"accepted-late":      func(c *capture) { c.Expires = c.Accepted },
		"invalid-duration":   func(c *capture) { c.Receipt.CompletedAt = c.Receipt.StartedAt.Add(121 * time.Second) },
		"storage":            func(c *capture) { c.Receipt.Evidence.Storage.CloneVerified = false },
		"missing-generation": func(c *capture) { c.Receipt.HostGeneration = nil },
	} {
		t.Run(name, func(t *testing.T) {
			in := fixture(t)
			change(&in.Capture)
			out.Reset()
			if verify(bytes.NewReader(payload(t, in)), &out) || out.Len() != 0 {
				t.Fatal("accepted inconsistent receipt")
			}
		})
	}
	for name, change := range map[string]func(*expected){
		"boot":       func(p *expected) { p.Boot = p.Filesystem },
		"machine":    func(p *expected) { p.Machine = p.Node },
		"filesystem": func(p *expected) { p.Filesystem = p.Boot },
		"device":     func(p *expected) { p.Device++ },
		"initrd":     func(p *expected) { p.Artifacts.Initrd = strings.Repeat("c", 64) },
		"helper":     func(p *expected) { p.Artifacts.Helper = strings.Repeat("d", 64) },
		"data-disk":  func(p *expected) { p.Artifacts.DataDisk = strings.Repeat("1", 64) },
		"late":       func(p *expected) { p.From += 2 },
		"early":      func(p *expected) { p.Until = p.From + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			in := fixture(t)
			change(&in.Expected)
			if valid(in.Expected, in.Capture) {
				t.Fatal("ignored reviewed input")
			}
		})
	}
}

func TestStrictEncoding(t *testing.T) {
	raw := string(payload(t, fixture(t)))
	for _, bad := range []string{raw + raw, strings.Repeat(" ", 1<<17) + raw, strings.Replace(raw, "\"epoch\":1", "\"epoch\":0,\"epoch\":1", 1), strings.Replace(raw, "\"ready\":false,", "", 1), strings.Replace(raw, "\"scope\":", "\"Scope\":", 1), strings.Replace(raw, "\"current\":", "\"extra\":1,\"current\":", 1)} {
		var out bytes.Buffer
		if verify(strings.NewReader(bad), &out) || out.Len() != 0 {
			t.Fatal("ambiguous request accepted")
		}
	}
}

func TestWrongShapeOrAbsentInitrdEvenWithFreshDigest(t *testing.T) {
	for _, which := range []string{"shape", "initrd"} {
		in := fixture(t)
		g := *in.Capture.Receipt.HostGeneration
		if which == "shape" {
			g.RuntimeProfile = nil
			g.RuntimeProfileSHA256 = ""
		} else {
			g.Artifacts.Initrd = ""
			in.Expected.Artifacts.Initrd = ""
		}
		r := transitiontest.QualificationReceipt(g, in.Capture.Challenge)
		in.Capture.Receipt = r
		in.Capture.Generation = r.GenerationSHA256
		in.Capture.ChallengeGeneration = r.GenerationSHA256
		b, _ := json.Marshal(r)
		in.Capture.ReceiptSHA = fmt.Sprintf("%x", sha256.Sum256(b))
		if valid(in.Expected, in.Capture) {
			t.Fatal("accepted", which)
		}
	}
}
