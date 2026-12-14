package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func recordPath(path string, mode os.FileMode, noHash bool) (record, error) {
	dev, ino, uid, gid, e := fileIdentity(path)
	if e != nil {
		return record{}, e
	}
	r := record{Path: path, Mode: uint32(mode), Device: dev, Inode: ino, UID: uid, GID: gid}
	r.Stamp, e = fsidentity.ObservePath(path, dev, ino)
	if e != nil {
		return record{}, e
	}
	if !noHash {
		b, e := os.ReadFile(path)
		if e != nil {
			return r, e
		}
		r.SHA256 = hash(b)
	}
	return r, nil
}
func verifyRecord(r record, isState bool) error {
	dev, ino, uid, gid, e := fileIdentity(r.Path)
	if e != nil || !r.Stamp.MatchesPath(r.Path, r.Device, dev, ino) || ino != r.Inode || uid != r.UID || gid != r.GID {
		return ErrRecoveryRequired
	}
	s, e := os.Lstat(r.Path)
	if e != nil || s.Mode().Perm() != os.FileMode(r.Mode) {
		return ErrRecoveryRequired
	}
	if isState {
		if !s.IsDir() || uid != UID || gid != GID || r.Mode != 0700 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if e = rootPath(r.Path, false); e != nil {
		return ErrRecoveryRequired
	}
	if !s.Mode().IsRegular() || uid != 0 {
		return ErrRecoveryRequired
	}
	if r.SHA256 != "" {
		if _, e := readPinned(Pin{r.Path, r.SHA256}, 512<<20); e != nil {
			return ErrRecoveryRequired
		}
	}
	return nil
}
func replay(ctx context.Context, p Plan, journal, state string) (Result, error) {
	result := Result{Status: "Incomplete", PlanDigest: p.Digest, JournalPath: journal}
	if e := rootPath(journal, true); e != nil {
		return result, ErrRecoveryRequired
	}
	s, e := os.Stat(journal)
	if e != nil || s.Mode().Perm() != 0700 {
		return result, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(journal)
	if e != nil || len(entries) != 2 {
		return result, ErrRecoveryRequired
	}
	for _, entry := range entries {
		if entry.Name() != "intent.json" && entry.Name() != "complete.json" {
			return result, ErrRecoveryRequired
		}
	}
	b, e := protected.ReadSecret(filepath.Join(journal, "intent.json"))
	if e != nil {
		return result, ErrRecoveryRequired
	}
	var intent struct {
		Version    int    `json:"version"`
		PlanDigest string `json:"plan_sha256"`
		UID        uint32 `json:"uid"`
		GID        uint32 `json:"gid"`
	}
	if decode(b, &intent) != nil || intent.Version != 1 || intent.PlanDigest != p.Digest || intent.UID != UID || intent.GID != GID {
		return result, ErrRecoveryRequired
	}
	b, e = protected.ReadSecret(filepath.Join(journal, "complete.json"))
	if e != nil {
		return result, ErrRecoveryRequired
	}
	var done completion
	if decode(b, &done) != nil || done.Version != 1 || done.PlanDigest != p.Digest || done.State.Path != state {
		return result, ErrRecoveryRequired
	}
	expected := expectedInstalledFiles(p)
	if len(done.Files) != len(expected) {
		return result, ErrRecoveryRequired
	}
	for _, f := range done.Files {
		if !expected[f.Path] {
			return result, ErrRecoveryRequired
		}
		delete(expected, f.Path)
		if e = validateFileRecord(p, f); e != nil {
			return result, e
		}
		if e = verifyRecord(f, false); e != nil {
			return result, e
		}
	}
	if e = verifyRetirementReceipt(p, done, configRoot+"/helper.json"); e != nil {
		return result, e
	}
	if e = verifyMountTarget(done.MountTarget); e != nil {
		return result, e
	}
	if e = verifyRecord(done.State, true); e != nil {
		return result, e
	}
	result, e = healthy(ctx, p, journal)
	result.Replayed = true
	result.ResumeRetirementPolicy = done.ResumeRetirementPolicy
	return result, e
}
func healthy(ctx context.Context, p Plan, journal string) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		result, err := inspectHealthy(ctx, p, journal)
		if err == nil {
			return result, nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, err
		case <-timer.C:
		}
	}
}
func inspectHealthy(ctx context.Context, p Plan, journal string) (Result, error) {
	r := Result{Status: "Incomplete", PlanDigest: p.Digest, JournalPath: journal}
	if p.Forwarding != nil {
		state, e := inspect(ctx, networkUnitName)
		if e != nil {
			return r, e
		}
		if state.ActiveState != "active" || state.SubState != "exited" || state.FragmentPath != unitPath(networkUnitName) || state.DropInPaths != "" {
			return r, errors.New("owned forwarding unit not healthy")
		}
		if e = verifyForwardingCompletion(ctx, networkConfigPath); e != nil {
			return r, e
		}
	}

	for _, item := range []struct {
		name   string
		uid    uint32
		target *ServiceState
	}{{helperUnitName, 0, &r.Helper}, {nodeUnitName, UID, &r.Node}} {
		state, e := inspect(ctx, item.name)
		if e != nil {
			return r, e
		}
		*item.target = state
		if state.LoadState != "loaded" || state.ActiveState != "active" || state.SubState != "running" || state.MainPID <= 0 || state.FragmentPath != unitPath(item.name) || state.DropInPaths != "" || (p.Config.Installer.EnableService && state.UnitFileState != "enabled") || (!p.Config.Installer.EnableService && state.UnitFileState != "disabled") {
			return r, errors.New("service not verified active under owned unit")
		}
		b, e := os.ReadFile("/proc/" + strconv.Itoa(state.MainPID) + "/status")
		if e != nil {
			return r, e
		}
		correct := false
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
				if len(fields) != 4 {
					return r, errors.New("service UID unavailable")
				}
				correct = true
				for _, v := range fields {
					if v != strconv.FormatUint(uint64(item.uid), 10) {
						return r, errors.New("service UID mismatch")
					}
				}
			}
		}
		if !correct {
			return r, errors.New("service UID unavailable")
		}
		groupOK := false
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Gid:") {
				ids := strings.Fields(strings.TrimPrefix(line, "Gid:"))
				if len(ids) != 4 {
					return r, errors.New("service GID unavailable")
				}
				groupOK = true
				for _, v := range ids {
					if v != "61002" {
						return r, errors.New("service GID mismatch")
					}
				}
			}
		}
		if !groupOK {
			return r, errors.New("service GID unavailable")
		}
	}
	if e := verifyNodeMemory(ctx, p, r.Node.MainPID); e != nil {
		return r, e
	}
	if e := verifyHelperMemory(ctx, p, r.Helper.MainPID); e != nil {
		return r, e
	}
	r.Status = "SplitServicesRunning"
	return r, nil
}

func verifyMountTarget(r record) error { return verifyRootMountTarget(r, "/var/lib/shapebox-node") }
func verifyRootMountTarget(r record, expected string) error {
	if r.Path != expected || r.UID != 0 || r.GID != 0 || r.Mode != 0700 {
		return ErrRecoveryRequired
	}
	if e := rootPath(r.Path, true); e != nil {
		return ErrRecoveryRequired
	}
	dev, ino, uid, gid, e := fileIdentity(r.Path)
	if e != nil || !r.Stamp.MatchesPath(r.Path, r.Device, dev, ino) || ino != r.Inode || uid != 0 || gid != 0 {
		return ErrRecoveryRequired
	}
	s, e := os.Stat(r.Path)
	if e != nil || s.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	entries, e := os.ReadDir(r.Path)
	if e != nil || len(entries) != 0 {
		return ErrRecoveryRequired
	}
	return nil
}

// A valid JSON journal still must retain required hashes and fixed file modes.
func validateFileRecord(p Plan, r record) error {
	mode := uint32(0600)
	expectedHash := ""
	switch r.Path {
	case releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent":
		mode = 0555
		expectedHash = p.Agent.SHA256
	case unitPath(nodeUnitName):
		mode = 0644
		expectedHash = hash([]byte(p.NodeUnit))
	case unitPath(helperUnitName):
		mode = 0644
		expectedHash = hash([]byte(p.HelperUnit))
	case unitPath(networkUnitName):
		if p.Forwarding == nil {
			return ErrRecoveryRequired
		}
		mode = 0644
		expectedHash = hash([]byte(p.Forwarding.Unit))
	case networkConfigPath:
		if p.Forwarding == nil {
			return ErrRecoveryRequired
		}
		b, err := json.Marshal(networkConfig{1, p.Config.Installer.DataDir, p.Digest})
		if err != nil {
			return ErrRecoveryRequired
		}
		expectedHash = hash(b)
	case publicationCAPath:
		if p.Publication == nil || p.Publication.CA == nil {
			return ErrRecoveryRequired
		}
		expectedHash = p.Publication.CA.SHA256
	case configRoot + "/publication-backend.json":
		if p.Publication == nil {
			return ErrRecoveryRequired
		}
		expectedHash = hash(generatedPublicationBackend(p.Publication))
	case configRoot + "/publication-credentials.json":
		if p.Publication == nil {
			return ErrRecoveryRequired
		}
	case configRoot + "/runtime-trust.json":
		if p.RuntimeTrust == nil {
			return ErrRecoveryRequired
		}
		expectedHash = p.RuntimeTrust.SHA256
	case configRoot + "/server-ca.pem":
		expectedHash = p.ServerCA.SHA256
	case configRoot + "/node-ca.pem":
		expectedHash = p.NodeCA.SHA256
	case configRoot + "/helper.json":
		// Bound only with a retirement policy, so replay of earlier installs
		// keeps accepting the helper.json their installer generated.
		if p.Config.ResumeRetirementPolicy != nil {
			expectedHash = hash(helperConfigBytes(p))
		}
	}
	if r.UID != 0 || r.Mode != mode {
		return ErrRecoveryRequired
	}
	if r.Path == configRoot+"/ticket" || r.Path == configRoot+"/publication-credentials.json" {
		if r.SHA256 != "" {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !validHash(r.SHA256) || (expectedHash != "" && r.SHA256 != expectedHash) {
		return ErrRecoveryRequired
	}
	return nil
}

func expectedInstalledFiles(p Plan) map[string]bool {
	expected := map[string]bool{releaseRoot + "/releases/" + p.Agent.SHA256 + "/node-agent": true, configRoot + "/node.json": true, configRoot + "/ticket": true, configRoot + "/server-ca.pem": true, configRoot + "/node-ca.pem": true, configRoot + "/preflight.json": true, configRoot + "/helper.json": true, unitPath(nodeUnitName): true, unitPath(helperUnitName): true}
	if p.Forwarding != nil {
		expected[networkConfigPath] = true
		expected[unitPath(networkUnitName)] = true
	}
	if p.SmokeProfile != nil {
		expected[configRoot+"/smoke-profile.json"] = true
	}
	if p.RuntimeTrust != nil {
		expected[configRoot+"/runtime-trust.json"] = true
	}

	if p.Publication != nil {
		expected[configRoot+"/publication-backend.json"] = true
		expected[configRoot+"/publication-credentials.json"] = true
		if p.Publication.CA != nil {
			expected[publicationCAPath] = true
		}
	}
	return expected
}
