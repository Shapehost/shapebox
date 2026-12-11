package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

const installedUnit = "shapebox-node.service"

type ApplyResult struct {
	Status      string       `json:"status"`
	PlanDigest  string       `json:"plan_digest"`
	JournalPath string       `json:"journal_path"`
	Service     ServiceState `json:"service"`
}
type applyRoots struct{ opt, etc, unit string }
type fileAction struct {
	ID, Path, Digest string
	Mode             uint32
	Data             []byte `json:"-"`
}
type applyJournal struct {
	Version     int                   `json:"version"`
	PlanDigest  string                `json:"plan_digest"`
	Directories map[string]string     `json:"directories"`
	Files       map[string]fileAction `json:"files"`
	Phases      map[string]string     `json:"phases"`
}
type applyEngine struct {
	journal     applyJournal
	journalPath string
	fail        func(string) error
	strictPaths bool
}

func sumBytes(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func (e *applyEngine) save() error {
	b, err := json.MarshalIndent(e.journal, "", "  ")
	if err != nil {
		return err
	}
	return atomicOwnedWrite(e.journalPath, b, 0600, true)
}
func (e *applyEngine) point(name string) error {
	if e.fail != nil {
		return e.fail(name)
	}
	return nil
}
func verifyCurrent(p ApplyPlan, s Snapshot) error {
	if s.Status != "PreflightPassed" || s.MachineIDHash != p.Snapshot.MachineIDHash || s.MountID != p.Snapshot.MountID || s.DataDevice != p.Snapshot.DataDevice || s.DataInode != p.Snapshot.DataInode || s.DataDir != p.Config.DataDir {
		return errors.New("host or storage no longer matches plan")
	}
	expected := map[string]string{}
	for _, a := range p.Snapshot.Artifacts {
		expected[a.Kind+"\x00"+a.Path] = a.SHA256
	}
	if len(s.Artifacts) != len(expected) {
		return errors.New("artifact inventory changed")
	}
	for _, a := range s.Artifacts {
		if expected[a.Kind+"\x00"+a.Path] != a.SHA256 {
			return errors.New("artifact binding changed")
		}
	}
	return nil
}

// Apply installs only the inventory agent. It neither provisions a runtime nor
// authorizes a node for scheduling. Paths and the unit are fixed product scope.
func Apply(ctx context.Context, p ApplyPlan, runner ServiceRunner) (ApplyResult, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return ApplyResult{}, errors.New("apply requires Linux root")
	}
	if err := ValidateApplyPlan(p); err != nil {
		return ApplyResult{}, err
	}
	for _, parent := range []string{"/opt", "/etc", "/etc/systemd/system"} {
		if err := rootOwnedPath(parent); err != nil {
			return ApplyResult{}, errors.New("installation parent path unsafe")
		}
	}
	if err := rootOwnedPath(p.Config.DataDir); err != nil {
		return ApplyResult{}, err
	}
	if err := requireDataBoundary(p.Config.DataDir); err != nil {
		return ApplyResult{}, err
	}
	observed, err := Observe(ctx, p.Config)
	if err != nil {
		return ApplyResult{}, err
	}
	if err = verifyCurrent(p, observed); err != nil {
		return ApplyResult{}, err
	}
	return applyWithRoots(ctx, p, runner, applyRoots{"/opt/shapebox-node", "/etc/shapebox-node", "/etc/systemd/system/shapebox-node.service"}, nil)
}
func applyWithRoots(ctx context.Context, p ApplyPlan, runner ServiceRunner, roots applyRoots, fail func(string) error) (result ApplyResult, err error) {
	if runner == nil {
		return result, errors.New("service runner required")
	}
	// The existing data-directory inode provides an initial exclusive lock even
	// before a journal exists; no foreign empty journal directory is adopted.
	lock, err := lockApplyDirectory(p.Config.DataDir)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	lockedInfo, err := lock.Stat()
	if err != nil {
		return result, err
	}
	pathInfo, err := os.Lstat(p.Config.DataDir)
	if err != nil || !os.SameFile(lockedInfo, pathInfo) {
		return result, errors.New("data directory changed while locking")
	}
	device, inode := identity(lockedInfo)
	if device != p.Snapshot.DataDevice || inode != p.Snapshot.DataInode {
		return result, errors.New("locked data directory differs from plan")
	}
	if roots.opt == "/opt/shapebox-node" {
		if e := rootOwnedPath(p.Config.DataDir); e != nil {
			return result, e
		}
		// Re-checked under the lock: the boundary INS-42 relies on.
		if e := requireDataBoundary(p.Config.DataDir); e != nil {
			return result, e
		}
		fresh, e := Observe(ctx, p.Config)
		if e != nil {
			return result, e
		}
		if e = verifyCurrent(p, fresh); e != nil {
			return result, e
		}
	}
	actions, err := applyActions(ctx, p, roots)
	if err != nil {
		return result, err
	}
	journalDir := filepath.Join(p.Config.DataDir, "install-journal")
	journalPath := filepath.Join(journalDir, "journal.json")
	result = ApplyResult{Status: "Incomplete", PlanDigest: p.Digest, JournalPath: journalPath}
	engine := &applyEngine{journalPath: journalPath, fail: fail, strictPaths: roots.opt == "/opt/shapebox-node"}
	existing, statErr := os.Lstat(journalDir)
	if statErr == nil {
		if engine.strictPaths {
			if e := rootOwnedPath(journalDir); e != nil {
				return result, e
			}
		}
		state, e := runner.Inspect(ctx, installedUnit)
		if e != nil {
			return result, e
		}
		if state.DropInPaths != "" {
			return result, errors.New("unmanaged service drop-ins exist")
		}
		if !existing.IsDir() || existing.Mode()&os.ModeSymlink != 0 || existing.Mode().Perm() != 0700 {
			return result, errors.New("foreign journal directory")
		}
		b, e := protected.ReadSecret(journalPath)
		if e != nil {
			return result, errors.New("existing journal cannot establish ownership")
		}
		if e = decodeStrict(b, &engine.journal); e != nil || engine.journal.Version != 1 || engine.journal.PlanDigest != p.Digest || engine.journal.Directories == nil || engine.journal.Files == nil || engine.journal.Phases == nil {
			return result, errors.New("journal plan mismatch or invalid journal")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return result, statErr
	} else {
		for _, path := range []string{roots.opt, roots.etc, filepath.Join(p.Config.DataDir, "node-agent"), roots.unit} {
			if _, e := os.Lstat(path); e == nil {
				return result, errors.New("unmanaged installation path exists")
			} else if !errors.Is(e, os.ErrNotExist) {
				return result, e
			}
		}
		state, e := runner.Inspect(ctx, installedUnit)
		if e != nil {
			return result, e
		}
		if state.LoadState != "not-found" {
			return result, errors.New("unmanaged systemd unit exists")
		}
		engine.journal = applyJournal{Version: 1, PlanDigest: p.Digest, Directories: map[string]string{}, Files: map[string]fileAction{}, Phases: map[string]string{}}
		temp, e := os.MkdirTemp(p.Config.DataDir, ".install-journal-")
		if e != nil {
			return result, e
		}
		if e = os.Chmod(temp, 0700); e != nil {
			return result, e
		}
		b, _ := json.Marshal(engine.journal)
		if e = atomicOwnedWrite(filepath.Join(temp, "journal.json"), b, 0600, false); e != nil {
			return result, e
		}
		if e = syncDir(temp); e != nil {
			return result, e
		}
		if e = renameAbsent(temp, journalDir); e != nil {
			return result, e
		}
		if e = syncDir(p.Config.DataDir); e != nil {
			return result, e
		}
	}
	for _, path := range []string{roots.opt, roots.etc, filepath.Join(p.Config.DataDir, "node-agent")} {
		if err = engine.directory(path); err != nil {
			return result, err
		}
	}
	releaseDir := filepath.Join(roots.opt, "releases")
	if err = engine.directory(releaseDir); err != nil {
		return result, err
	}
	releaseDir = filepath.Join(releaseDir, p.Agent.SHA256)
	if err = engine.directory(releaseDir); err != nil {
		return result, err
	}
	for _, action := range actions {
		if err = ctx.Err(); err != nil {
			return result, err
		}
		if err = engine.file(action); err != nil {
			return result, err
		}
	}
	phases := []struct {
		name string
		run  func() error
	}{{"verify-unit", func() error { return runner.VerifyUnit(ctx, roots.unit) }}, {"daemon-reload", func() error { return runner.DaemonReload(ctx) }}}
	if p.Config.EnableService {
		phases = append(phases, struct {
			name string
			run  func() error
		}{"enable-unit", func() error { return runner.Enable(ctx, installedUnit) }})
	}
	phases = append(phases, struct {
		name string
		run  func() error
	}{"start-unit", func() error {
		state, e := runner.Inspect(ctx, installedUnit)
		if e != nil {
			return e
		}
		if state.DropInPaths != "" {
			return errors.New("unmanaged service drop-ins exist")
		}
		if state.FragmentPath != "" && state.FragmentPath != roots.unit {
			return errors.New("service fragment changed")
		}
		if state.ActiveState == "active" {
			return nil
		}
		return runner.Start(ctx, installedUnit)
	}})
	for _, phase := range phases {
		// Re-verify and reload are safe to repeat; start is reconciled through systemd.
		engine.journal.Phases[phase.name] = "intent"
		if err = engine.save(); err != nil {
			return result, err
		}
		if err = engine.point("before-" + phase.name); err != nil {
			return result, err
		}
		if err = phase.run(); err != nil {
			return result, err
		}
		if err = engine.point("after-" + phase.name); err != nil {
			return result, err
		}
		engine.journal.Phases[phase.name] = "complete"
		if err = engine.save(); err != nil {
			return result, err
		}
	}
	result.Service, err = runner.Inspect(ctx, installedUnit)
	if err != nil {
		return result, err
	}
	if result.Service.DropInPaths != "" || result.Service.ActiveState != "active" || result.Service.MainPID <= 0 || result.Service.FragmentPath != roots.unit {
		return result, errors.New("installed agent service is not verified active")
	}
	result.Status = "InventoryAgentRunning"
	return result, nil
}
func applyActions(ctx context.Context, p ApplyPlan, roots applyRoots) ([]fileAction, error) {
	configBytes, err := protected.ReadSecret(p.NodeConfigSource)
	if err != nil || sumBytes(configBytes) != p.NodeConfigSHA256 {
		return nil, errors.New("node configuration source changed")
	}
	var node nodeclient.Config
	if err = decodeStrict(configBytes, &node); err != nil {
		return nil, err
	}
	if err = node.Validate(); err != nil {
		return nil, err
	}
	readPinned := func(path, digest string) ([]byte, error) {
		actual, _, e := hashArtifact(ctx, path)
		if e != nil || actual != digest {
			return nil, errors.New("pinned artifact changed")
		}
		f, e := openArtifact(path)
		if e != nil {
			return nil, errors.New("pinned source open failed")
		}
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() {
			f.Close()
			return nil, errors.New("pinned source is not regular")
		}
		b, e := io.ReadAll(io.LimitReader(f, 512*1024*1024+1))
		closeErr := f.Close()
		if e != nil || closeErr != nil || len(b) > 512*1024*1024 || sumBytes(b) != digest {
			return nil, errors.New("pinned copy changed")
		}
		return b, nil
	}
	agent, err := readPinned(p.Agent.Path, p.Agent.SHA256)
	if err != nil {
		return nil, err
	}
	serverCA, err := readPinned(p.ServerCA.Path, p.ServerCA.SHA256)
	if err != nil {
		return nil, err
	}
	nodeCA, err := readPinned(p.NodeCA.Path, p.NodeCA.SHA256)
	if err != nil {
		return nil, err
	}
	ticket, err := protected.ReadSecret(node.TicketFile)
	if err != nil {
		return nil, errors.New("cannot read protected enrollment token")
	}
	node.ServerCAFile = filepath.Join(roots.etc, "server-ca.pem")
	node.NodeCAFile = filepath.Join(roots.etc, "node-ca.pem")
	node.TicketFile = filepath.Join(roots.etc, "enrollment-token")
	node.StateDirectory = filepath.Join(p.Config.DataDir, "node-agent")
	rendered, err := json.MarshalIndent(node, "", "  ")
	if err != nil {
		return nil, err
	}
	unit, err := NodeUnit(p)
	if err != nil {
		return nil, err
	}
	if sumBytes(unit) != p.UnitSHA256 {
		return nil, errors.New("unit digest mismatch")
	}
	values := []struct {
		id, path string
		mode     uint32
		data     []byte
	}{{"agent", filepath.Join(roots.opt, "releases", p.Agent.SHA256, "node-agent"), 0555, agent}, {"server-ca", node.ServerCAFile, 0600, serverCA}, {"node-ca", node.NodeCAFile, 0600, nodeCA}, {"ticket", node.TicketFile, 0600, ticket}, {"node-config", filepath.Join(roots.etc, "node.json"), 0600, rendered}, {"unit", roots.unit, 0644, unit}}
	actions := make([]fileAction, 0, len(values))
	for _, v := range values {
		actions = append(actions, fileAction{v.id, v.path, sumBytes(v.data), v.mode, v.data})
	}
	return actions, nil
}
func (e *applyEngine) directory(path string) error {
	if e.strictPaths {
		if err := rootOwnedPath(filepath.Dir(path)); err != nil {
			return errors.New("managed parent path unsafe")
		}
	}
	if prior, ok := e.journal.Directories[path]; ok {
		info, err := os.Lstat(path)
		if err == nil {
			if e.strictPaths {
				if e2 := rootOwnedPath(path); e2 != nil {
					return e2
				}
			}
			marker, readErr := protected.ReadSecret(filepath.Join(path, ".shapebox-owner"))
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 || readErr != nil || string(marker) != e.journal.PlanDigest {
				return errors.New("owned directory conflicts")
			}
			if err = syncDir(path); err != nil {
				return err
			}
			if err = syncDir(filepath.Dir(path)); err != nil {
				return err
			}
			if prior != "complete" {
				e.journal.Directories[path] = "complete"
				return e.save()
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if _, err := os.Lstat(path); err == nil {
			return errors.New("unmanaged directory exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	e.journal.Directories[path] = "intent"
	if err := e.save(); err != nil {
		return err
	}
	if err := e.point("before-dir-" + filepath.Base(path)); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	temp, err := os.MkdirTemp(parent, ".shapebox-owned-")
	if err != nil {
		return err
	}
	if err = os.Chmod(temp, 0700); err != nil {
		return err
	}
	if err = atomicOwnedWrite(filepath.Join(temp, ".shapebox-owner"), []byte(e.journal.PlanDigest), 0600, false); err != nil {
		return err
	}
	if err = syncDir(temp); err != nil {
		return err
	}
	if err = renameAbsent(temp, path); err != nil {
		return err
	}
	if err = syncDir(parent); err != nil {
		return err
	}
	if err = e.point("after-dir-" + filepath.Base(path)); err != nil {
		return err
	}
	e.journal.Directories[path] = "complete"
	return e.save()
}
func (e *applyEngine) file(a fileAction) error {
	if e.strictPaths {
		if err := rootOwnedPath(filepath.Dir(a.Path)); err != nil {
			return errors.New("managed file parent unsafe")
		}
	}
	if prior, ok := e.journal.Files[a.ID]; ok {
		if prior.Path != a.Path || prior.Digest != a.Digest || prior.Mode != a.Mode {
			return errors.New("file action differs from journal")
		}
	}
	info, err := os.Lstat(a.Path)
	if err == nil {
		if _, owned := e.journal.Files[a.ID]; !owned {
			return errors.New("unmanaged file exists")
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != os.FileMode(a.Mode) {
			return errors.New("owned file type or mode conflicts")
		}
		b, err := boundedRead(a.Path, 512*1024*1024)
		if err != nil || sumBytes(b) != a.Digest {
			return errors.New("owned file content conflicts")
		}
		f, e2 := openArtifact(a.Path)
		if e2 != nil {
			return e2
		}
		e2 = f.Sync()
		closeErr := f.Close()
		if e2 != nil {
			return e2
		}
		if closeErr != nil {
			return closeErr
		}
		if e2 = syncDir(filepath.Dir(a.Path)); e2 != nil {
			return e2
		}
		if e.journal.Phases["file-"+a.ID] != "complete" {
			e.journal.Phases["file-"+a.ID] = "complete"
			return e.save()
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	e.journal.Files[a.ID] = fileAction{ID: a.ID, Path: a.Path, Digest: a.Digest, Mode: a.Mode}
	e.journal.Phases["file-"+a.ID] = "intent"
	if err = e.save(); err != nil {
		return err
	}
	if err = e.point("before-file-" + a.ID); err != nil {
		return err
	}
	if err = atomicOwnedWrite(a.Path, a.Data, os.FileMode(a.Mode), false); err != nil {
		return err
	}
	if err = e.point("after-file-" + a.ID); err != nil {
		return err
	}
	e.journal.Phases["file-"+a.ID] = "complete"
	return e.save()
}
func atomicOwnedWrite(path string, data []byte, mode os.FileMode, replace bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".shapebox-write-")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = f.Chmod(mode); err == nil {
		var n int
		n, err = f.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errors.New("journal replacement target unsafe")
		}
		err = os.Rename(temp, path)
	} else {
		err = linkAbsent(temp, path)
	}
	if err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
