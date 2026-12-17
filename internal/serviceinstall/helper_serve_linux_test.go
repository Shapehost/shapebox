package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Run only in a disposable root container with private TMPDIR and /run.
// Exercise the fleet setup inside Serve. The installed command also needs
// delegated cgroups, and a qualification lane needs host network inventory.
func TestHelperServeDrainedFleet(t *testing.T) {
	inputs := os.Getenv("SHAPEBOX_TEST_POLICY_ARTIFACTS")
	if inputs == "" {
		t.Skip("supply the pinned Firecracker and jailer in a disposable Linux container")
	}
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("fixture requires root UID and GID")
	}
	t.Setenv("NOTIFY_SOCKET", "")
	defer hostruntime.SetVMMExitReporter(nil)
	dir := t.TempDir()
	// The socket parent must be private even with the container's default umask.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	synthetic := func(name string) hostruntime.Artifact {
		raw := []byte(name)
		return hostruntime.Artifact{Path: write(name, raw), SHA256: hash(raw)}
	}
	pinned := func(name, digest string) hostruntime.Artifact {
		t.Helper()
		path := filepath.Join(inputs, name)
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatalf("expected non-executable private %s fixture", name)
		}
		// NewPersistentFleet verifies both files against its release pins.
		return hostruntime.Artifact{Path: path, SHA256: digest}
	}
	workspace := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	shape := runtimeprofile.Legacy()
	profile := hostruntime.Profile{
		Version: 1, Workspace: workspace, UID: 61001, GID: 61001,
		CgroupRoot:     hostruntime.DelegatedCgroupRoot,
		RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
		Firecracker: pinned("firecracker", "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61"),
		Jailer:      pinned("jailer", "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33"),
		Kernel:      synthetic("kernel"), RootFS: synthetic("rootfs"), DataDisk: synthetic("data"),
	}
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := localhelper.RuntimeTrust{NodeID: "fixture", PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	preflight := installer.Config{DataDir: dir, MinMemoryBytes: 1, MinDiskBytes: 1,
		Artifacts: []installer.Artifact{{Kind: "kernel", Path: profile.Kernel.Path, SHA256: profile.Kernel.SHA256}}}
	cfgPath := write("helper.json", upgradeJSON(t, localhelper.Config{
		SocketPath: filepath.Join(dir, "helper.sock"), AllowedUID: new(uint32),
		PreflightConfigFile: write("preflight.json", upgradeJSON(t, preflight)),
		SmokeProfileFile:    write("profile.json", upgradeJSON(t, profile)),
		RuntimeTrustFile:    write("trust.json", upgradeJSON(t, trust)),
		RuntimeCapacity:     &hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 1, MemoryMiB: 768, DiskMiB: 768},
	}))
	snapshot := func() [32]byte {
		t.Helper()
		got, err := snapshotHelperWorkspace(workspace)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	serve := func() [32]byte {
		t.Helper()
		cfg, err := localhelper.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		done := make(chan error, 1)
		go func() { done <- localhelper.Serve(ctx, cfg); close(done) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error("helper shutdown", err)
			}
			for _, path := range []string{cfg.SocketPath, localhelper.OperatorRecoverySocket(cfg)} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Error("socket not removed", path, err)
				}
			}
		}()
		for {
			if _, err := localhelper.ProcessMetricsOf(ctx, cfg.SocketPath); err == nil {
				break
			}
			select {
			case err := <-done:
				t.Fatal("helper exited before serving", err)
			case <-ctx.Done():
				t.Fatal("helper never served metrics", ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		}
		if err := hostruntime.VerifyFleetWorkspace(profile, *cfg.RuntimeCapacity); err != nil {
			t.Fatal("fleet workspace", err)
		}
		return snapshot()
	}
	empty := snapshot()
	initialized := serve()
	if initialized == empty || initialized != snapshot() {
		t.Fatal("expected a durable change on initial fleet setup")
	}
	if _, err := os.Lstat(filepath.Join(workspace, "runtime-base-profile.json")); err != nil {
		t.Fatal("missing fleet binding", err)
	}
	during := serve()
	after := snapshot()
	if during != initialized || after != initialized {
		t.Fatal("helper changed the drained fleet workspace")
	}

	// Exercise the comparison with the observed digests. The signed
	// fixture is synthetic and does not attest the running test binary.
	f := newUpgradeFixture(t)
	f.e.Compat.Record.HelperStartWritesState = false
	_, catalog := archiveUpgrade(t, f, "new")
	check := func(before, serving, stopped [32]byte) error {
		pin := f.b.ManifestSHA256
		return checkHelperDeclaration(t.Context(), catalog[pin], f.e.Manifest.Version, pin, 2, []byte("new"), before, serving, stopped)
	}
	if check(empty, initialized, initialized) != ErrRecoveryRequired || check(initialized, during, after) != nil {
		t.Fatal("incorrect write declaration result for observed fleet startup")
	}
}
