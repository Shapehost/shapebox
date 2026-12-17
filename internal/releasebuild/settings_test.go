package releasebuild

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestBuildRefusesUnexpectedBinarySettings(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"GOOS", "darwin"}, {"GOARCH", "arm64"}, {"CGO_ENABLED", "1"}, {"-trimpath", "false"},
		{"vcs", "git"}, {"vcs.revision", "private-value"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			o, run := fixture(t)
			old := readBuildInfo
			readBuildInfo = func(path string) (*debug.BuildInfo, error) {
				bi, err := old(path)
				if err == nil && filepath.Base(path) == "shapebox" {
					for i, s := range bi.Settings {
						if s.Key == tc.key {
							bi.Settings[i].Value = tc.value
							return bi, nil
						}
					}
					bi.Settings = append(bi.Settings, debug.BuildSetting{Key: tc.key, Value: tc.value})
				}
				return bi, err
			}
			_, err := build(t.Context(), o, run)
			var sc *SupplyChainError
			if !errors.As(err, &sc) || !strings.Contains(err.Error(), "shapebox") || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unexpected settings result: %v", err)
			}
			if _, err := os.Lstat(o.OutputDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed build left output")
			}
		})
	}
}

func TestBinarySettingsRequireUniqueEvidence(t *testing.T) {
	valid := []debug.BuildSetting{
		{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"},
		{Key: "CGO_ENABLED", Value: "0"}, {Key: "-trimpath", Value: "true"},
	}
	if !validBinarySettings(valid) {
		t.Fatal("valid settings rejected")
	}
	for i, setting := range valid {
		missing := append([]debug.BuildSetting{}, valid[:i]...)
		missing = append(missing, valid[i+1:]...)
		if validBinarySettings(missing) || validBinarySettings(append(valid, setting)) {
			t.Errorf("missing or duplicate %s accepted", setting.Key)
		}
	}
}

// Exercise the producer on real executables without a key or archive.
// Use only the local toolchain and a populated module cache.
func TestOfflineBinarySettings(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RELEASE_SETTINGS") != "1" {
		t.Skip("opt in to five offline Linux builds")
	}
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	notices := os.Getenv("SHAPEBOX_TEST_RELEASE_NOTICES") == "1"
	var commit string
	if notices {
		// Match the producer's checkout root before checking packaged
		// parents. On macOS /tmp itself may be a symlink.
		repo, err = filepath.EvalSymlinks(repo)
		if err != nil {
			t.Fatal(err)
		}
		commit, err = cleanHead(t.Context(), command, repo)
		if err != nil {
			t.Fatal(err)
		}
	}
	env := append(goEnvironment(), "GOPROXY=off", "GOSUMDB=off", "GOMAXPROCS=2")
	dir := t.TempDir()
	var infos []binaryInfo
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if _, err := command(t.Context(), "go", binaryArgs(path, name), env, repo); err != nil {
				t.Fatal("offline build:", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			info, err := inspectBinary(t.Context(), command, "go", env, repo, path, name, int64(len(raw)), digest(raw))
			if err != nil {
				t.Fatal(err)
			}
			id, err := command(t.Context(), "go", []string{"tool", "buildid", path}, env, repo)
			if err != nil || string(id) != "\n" {
				t.Fatal("cannot confirm empty build ID")
			}
			if info.Vendored != (name == "control-plane") {
				t.Fatal("unexpected browser dependency")
			}
			infos = append(infos, info)
			t.Logf("%d bytes SHA-256 %s linked modules %d browser %t", info.Size, info.SHA256, len(info.Deps), info.Vendored)
		})
	}

	if len(infos) != len(names) {
		t.Fatal("incomplete set of binaries")
	}
	inv, err := collectInventory(t.Context(), command, "go", env, repo, infos)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d distinct components", len(inv.all))
	if !notices {
		return
	}

	// Exercise the same metadata writers as a release, without a manifest,
	// a key or an archive. The independent reader gets only temporary files.
	stage := t.TempDir()
	project, licence, err := projectLicense(repo, stage)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := supplyChainFiles(t.Context(), command, "go", env, repo, stage, "v0.0.0-offline", commit, licence, infos)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range append(project, metadata...) {
		t.Logf("%s SHA-256 %s", entry.Path, entry.SHA256)
	}
	reader := exec.CommandContext(t.Context(), "python3", "-IB", "scripts/lab/release_source_smoke.py", commit, stage, dir)
	reader.Dir, reader.Env = repo, env
	output, err := reader.CombinedOutput()
	if err != nil {
		t.Fatalf("offline notices comparison failed: %v %s", err, output)
	}
	if after, err := cleanHead(t.Context(), command, repo); err != nil || after != commit {
		t.Fatal("source changed during offline comparison")
	}
	t.Log(strings.TrimSpace(string(output)))
}
