package hostruntime

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var ErrExportBusy = errors.New("snapshot export reader busy")
var exportName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type ExportCommand struct {
	PublicationFormat      *PublicationFormat        `json:"publication_format,omitempty"`
	Version                int                       `json:"version"`
	PublicationID          string                    `json:"publication_id"`
	OperationID            string                    `json:"operation_id"`
	ProjectID              string                    `json:"project_id"`
	SnapshotID             string                    `json:"snapshot_id"`
	SnapshotManifestSHA256 string                    `json:"snapshot_manifest_sha256"`
	NodeID                 string                    `json:"node_id"`
	NodeGenerationSHA256   string                    `json:"node_generation_sha256"`
	QualifiedProfileSHA256 string                    `json:"qualified_profile_sha256"`
	BackendID              string                    `json:"backend_id"`
	BackendConfigSHA256    string                    `json:"backend_config_sha256"`
	BackendScope           string                    `json:"backend_scope"`
	Source                 snapshotexport.SourceSpec `json:"source"`
	StagingMiB             int64                     `json:"staging_mib"`
	RemoteMiB              int64                     `json:"remote_mib"`
}

func (c ExportCommand) Valid() bool {
	if !((c.Version == 1 && c.PublicationFormat == nil) || (c.Version == 2 && c.PublicationFormat != nil && c.PublicationFormat.Valid())) || !operationPattern.MatchString(c.PublicationID) || !operationPattern.MatchString(c.OperationID) || !exportName.MatchString(c.NodeID) || !exportName.MatchString(c.BackendID) || c.Source.Validate() != nil || c.StagingMiB != 40 {
		return false
	}
	for _, s := range []string{c.SnapshotManifestSHA256, c.NodeGenerationSHA256, c.QualifiedProfileSHA256, c.BackendConfigSHA256} {
		if !digestPattern.MatchString(s) {
			return false
		}
	}
	return (c.BackendScope == "local" || c.BackendScope == "independent_unqualified") && c.Source.ProjectID == c.ProjectID && c.Source.SnapshotID == c.SnapshotID && c.Source.SourceManifestSHA256 == c.SnapshotManifestSHA256 && c.RemoteMiB == (c.Source.Root.Bytes+c.Source.Data.Bytes+(1<<20)-1)>>20
}
func (c ExportCommand) SHA256() string { return snapshotHash(c) }

type ExportDecision struct {
	Version        int    `json:"version"`
	PublicationID  string `json:"publication_id"`
	OperationID    string `json:"operation_id"`
	CommandSHA256  string `json:"command_sha256"`
	Outcome        string `json:"outcome"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
}

func (d ExportDecision) ValidFor(c ExportCommand) bool {
	return c.Valid() && d.Version == 1 && d.PublicationID == c.PublicationID && d.OperationID == c.OperationID && d.CommandSHA256 == c.SHA256() && ((d.Outcome == "verified" && digestPattern.MatchString(d.ManifestSHA256)) || (d.Outcome == "canceled" && d.ManifestSHA256 == ""))
}
func (d ExportDecision) SHA256() string { return snapshotHash(d) }

type ExportStatus struct {
	Version       int             `json:"version"`
	Command       ExportCommand   `json:"command"`
	CommandSHA256 string          `json:"command_sha256"`
	State         string          `json:"state"`
	Decision      *ExportDecision `json:"decision,omitempty"`
}

func (s ExportStatus) ValidFor(c ExportCommand) bool {
	return s.Version == 1 && c.Valid() && s.Command.SHA256() == c.SHA256() && s.CommandSHA256 == c.SHA256() && ((s.Decision == nil && (s.State == "preparing" || s.State == "prepared")) || (s.Decision != nil && s.Decision.ValidFor(c) && (s.State == "closing" || s.State == "released")))
}

type ExportChunk struct {
	Bytes  []byte
	SHA256 string
	once   sync.Once
	close  func()
}

func (c *ExportChunk) Close() error {
	if c != nil {
		c.once.Do(func() {
			if c.close != nil {
				c.close()
			}
		})
	}
	return nil
}

func exportDirectory(workspace string, create bool) (string, error) {
	dir := filepath.Join(workspace, "snapshot-exports")
	if create {
		if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
			return "", e
		}
	}
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) && !create {
		return dir, nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return "", ErrRecoveryRequired
	}
	if create {
		return dir, syncDir(workspace)
	}
	return dir, nil
}
func readExports(workspace string) (map[string]ExportStatus, error) {
	out := map[string]ExportStatus{}
	dir, e := exportDirectory(workspace, false)
	if e != nil {
		return nil, e
	}
	handle, e := os.Open(dir)
	if os.IsNotExist(e) {
		return out, nil
	}
	if e != nil {
		return nil, ErrRecoveryRequired
	}
	fs, e := handle.ReadDir(5121)
	closeErr := handle.Close()
	if (e != nil && e != io.EOF) || closeErr != nil || len(fs) > 5120 {
		return nil, ErrRecoveryRequired
	}
	records := map[string]map[string]ExportStatus{}
	seals := map[string]exportSeal{}
	for _, f := range fs {
		n := f.Name()
		if f.IsDir() || len(n) < 33 || !operationPattern.MatchString(n[:32]) {
			return nil, ErrRecoveryRequired
		}
		id := n[:32]
		state := strings.TrimSuffix(n[33:], ".json")
		if n[32:] == ".seal.json" {
			var seal exportSeal
			raw, err := readJournalFile(filepath.Join(dir, n), true)
			if err != nil || decode(raw, &seal) != nil || !digestPattern.MatchString(seal.CommandSHA256) || seal.Root.Inode == 0 || seal.Data.Inode == 0 {
				return nil, ErrRecoveryRequired
			}
			seals[id] = seal
			continue
		}
		// A cancellation before Begin is one atomic terminal record. A preparing
		// intermediate would allow a delayed Begin to reopen after a crash.
		if n[32:] == ".canceled-before-begin.json" {
			raw, err := readJournalFile(filepath.Join(dir, n), true)
			var terminal ExportStatus
			if err != nil || decode(raw, &terminal) != nil || !terminal.ValidFor(terminal.Command) || terminal.Command.PublicationID != id || terminal.State != "released" || terminal.Decision == nil || terminal.Decision.Outcome != "canceled" {
				return nil, ErrRecoveryRequired
			}
			if records[id] == nil {
				records[id] = map[string]ExportStatus{}
			}
			records[id]["canceled-before-begin"] = terminal
			continue
		}
		if n[32] != '.' || n != id+"."+state+".json" || (state != "preparing" && state != "prepared" && state != "closing" && state != "released") {
			return nil, ErrRecoveryRequired
		}
		raw, e := readJournalFile(filepath.Join(dir, n), true)
		var s ExportStatus
		if e != nil || decode(raw, &s) != nil || !s.ValidFor(s.Command) || s.State != state || s.Command.PublicationID != id {
			return nil, ErrRecoveryRequired
		}
		if records[id] == nil {
			records[id] = map[string]ExportStatus{}
		}
		records[id][state] = s
	}
	// One directory barrier for every record read above (see scanJournal).
	if e := syncDir(dir); e != nil {
		return nil, e
	}
	if len(records) > 1024 {
		return nil, ErrRecoveryRequired
	}
	for id := range seals {
		if records[id] == nil {
			return nil, ErrRecoveryRequired
		}
	}
	ops := map[string]string{}
	for id, rs := range records {
		if terminal, ok := rs["canceled-before-begin"]; ok {
			_, sealed := seals[id]
			if len(rs) != 1 || sealed {
				return nil, ErrRecoveryRequired
			}
			if old := ops[terminal.Command.OperationID]; old != "" && old != id {
				return nil, ErrRecoveryRequired
			}
			ops[terminal.Command.OperationID] = id
			out[id] = terminal
			continue
		}
		base, ok := rs["preparing"]
		if !ok {
			return nil, ErrRecoveryRequired
		}
		if old := ops[base.Command.OperationID]; old != "" && old != id {
			return nil, ErrRecoveryRequired
		}
		ops[base.Command.OperationID] = id
		if seal, ok := seals[id]; ok {
			if seal.CommandSHA256 != base.CommandSHA256 || seal.Root.Bytes != base.Command.Source.Root.Bytes || seal.Root.SHA256 != base.Command.Source.Root.SHA256 || seal.Data.Bytes != base.Command.Source.Data.Bytes || seal.Data.SHA256 != base.Command.Source.Data.SHA256 {
				return nil, ErrRecoveryRequired
			}
		}
		if _, ok := rs["prepared"]; ok {
			if _, ok := seals[id]; !ok {
				return nil, ErrRecoveryRequired
			}
		}
		for _, state := range []string{"prepared", "closing", "released"} {
			if s, ok := rs[state]; ok {
				if s.CommandSHA256 != base.CommandSHA256 {
					return nil, ErrRecoveryRequired
				}
				if state == "released" {
					closing, ok := rs["closing"]
					if !ok || closing.Decision.SHA256() != s.Decision.SHA256() {
						return nil, ErrRecoveryRequired
					}
				}
				base = s
			}
		}
		out[id] = base
	}
	return out, nil
}
func writeExport(workspace string, s ExportStatus) error {
	dir, e := exportDirectory(workspace, true)
	if e != nil {
		return e
	}
	return snapshotWrite(dir, s.Command.PublicationID+"."+s.State+".json", s)
}
func snapshotExportReferencesAbsent(workspace, id string) error {
	rs, e := readExports(workspace)
	if e != nil {
		return e
	}
	for _, r := range rs {
		if r.Command.SnapshotID == id && r.State != "released" {
			return ErrExportBusy
		}
	}
	return nil
}
func (f *PersistentFleet) LookupSnapshotExport(ctx context.Context, c ExportCommand) (ExportStatus, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookupExport(ctx, c)
}
func (f *PersistentFleet) lookupExport(ctx context.Context, c ExportCommand) (ExportStatus, bool, error) {
	var z ExportStatus
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	rs, e := readExports(f.p.Workspace)
	if e != nil {
		return z, false, e
	}
	s, ok := rs[c.PublicationID]
	if ok && s.CommandSHA256 != c.SHA256() {
		return z, false, ErrProfileConflict
	}
	return s, ok, nil
}
func (f *PersistentFleet) BeginSnapshotExport(ctx context.Context, c ExportCommand) (ExportStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z ExportStatus
	if f.closed {
		return z, ErrRecoveryRequired
	}
	s, ok, e := f.lookupExport(ctx, c)
	if e != nil {
		return z, e
	}
	if ok && s.State != "preparing" {
		if s.State == "prepared" {
			return s, nil
		}
		return z, ErrRecoveryRequired
	}
	p := f.p
	if f.qualification != nil {
		p = f.qualification.profile
	}
	if c.QualifiedProfileSHA256 != profileHash(p) {
		return z, ErrProfileConflict
	}
	rs, e := readExports(f.p.Workspace)
	if e != nil {
		return z, e
	}
	if !ok && len(rs) >= 1024 {
		return z, ErrRecoveryRequired
	}
	for _, r := range rs {
		if r.Command.OperationID == c.OperationID && r.Command.PublicationID != c.PublicationID {
			return z, ErrProfileConflict
		}
	}
	dir := filepath.Join(f.p.Workspace, "paired-snapshots")
	snapshots, e := readSnapshots(dir)
	if e != nil {
		return z, e
	}
	snap, exists := snapshots[c.SnapshotID]
	if !exists || !snap.Ready || snap.DeleteIntent || snap.Deleted {
		return z, ErrRecoveryRequired
	}
	m := snap.Intent.Manifest
	if m.SHA256() != c.SnapshotManifestSHA256 || m.Command.ProjectID != c.ProjectID || m.Command.SourceNodeID != c.NodeID || m.Command.SourceNodeGenerationSHA256 != c.NodeGenerationSHA256 || m.Command.QualifiedProfileSHA256 != c.QualifiedProfileSHA256 || m.Root.Bytes != c.Source.Root.Bytes || m.Root.SHA256 != c.Source.Root.SHA256 || m.Data.Bytes != c.Source.Data.Bytes || m.Data.SHA256 != c.Source.Data.SHA256 {
		return z, ErrProfileConflict
	}
	if !ok {
		entries, err := f.entries()
		if err != nil {
			return z, err
		}
		_, _, usage, err := f.resourceUsage(entries)
		if err != nil {
			return z, err
		}
		if usage.DiskMiB > f.limits.DiskMiB-c.StagingMiB {
			return z, ErrExportBusy
		}
		s = ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "preparing"}
		if e = writeExport(f.p.Workspace, s); e != nil {
			return z, e
		}
	}
	if f.exportLease != nil {
		return z, ErrExportBusy
	}
	if e = saveExportSeal(f.p.Workspace, c); e != nil {
		return z, e
	}
	done := make(chan struct{})
	f.exportLease = done
	workCtx, cancel := context.WithCancel(ctx)
	stop := func() bool { return false }
	if f.ctx != nil {
		stop = context.AfterFunc(f.ctx, cancel)
	}
	f.mu.Unlock()
	e = verifySnapshotPair(workCtx, dir, snap.Intent)
	cancel()
	stop()
	f.mu.Lock()
	f.exportLease = nil
	close(done)
	if e != nil {
		return z, e
	}
	if f.closed {
		return z, ErrRecoveryRequired
	}
	current, found, err := f.lookupExport(ctx, c)
	if err != nil {
		return z, err
	}
	if !found || current.State != "preparing" {
		return z, ErrRecoveryRequired
	}
	if e = saveExportSeal(f.p.Workspace, c); e != nil {
		return z, e
	}
	s.State = "prepared"
	if e = writeExport(f.p.Workspace, s); e != nil {
		return z, e
	}
	return s, nil
}
func (f *PersistentFleet) ReleaseSnapshotExport(ctx context.Context, c ExportCommand, d ExportDecision) (ExportStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z ExportStatus
	if f.closed {
		return z, ErrRecoveryRequired
	}
	if !d.ValidFor(c) {
		return z, ErrInvalid
	}
	s, ok, e := f.lookupExport(ctx, c)
	if e != nil {
		return z, e
	}
	if !ok {
		if d.Outcome != "canceled" {
			return z, ErrRecoveryRequired
		}
		records, err := readExports(f.p.Workspace)
		if err != nil {
			return z, err
		}
		if len(records) >= 1024 {
			return z, ErrRecoveryRequired
		}
		for _, old := range records {
			if old.Command.OperationID == c.OperationID {
				return z, ErrProfileConflict
			}
		}
		if err = ctx.Err(); err != nil {
			return z, err
		}
		dir, err := exportDirectory(f.p.Workspace, true)
		if err != nil {
			return z, err
		}
		s = ExportStatus{Version: 1, Command: c, CommandSHA256: c.SHA256(), State: "released", Decision: &d}
		// No source was ever opened for this absent identity. A global lease
		// belonging to another export is untouched and need not be drained.
		if err = snapshotWrite(dir, c.PublicationID+".canceled-before-begin.json", s); err != nil {
			return z, err
		}
		return s, nil
	}
	if s.Decision != nil && s.Decision.SHA256() != d.SHA256() {
		return z, ErrProfileConflict
	}
	if s.State == "released" {
		return s, nil
	}
	s.State = "closing"
	s.Decision = &d
	if e = writeExport(f.p.Workspace, s); e != nil {
		return z, e
	}
	if f.exportLease != nil {
		return s, ErrExportBusy
	}
	s.State = "released"
	if e = writeExport(f.p.Workspace, s); e != nil {
		return z, e
	}
	return s, nil
}
func (f *PersistentFleet) AcquireSnapshotExportChunk(ctx context.Context, c ExportCommand, role string, index int64) (*ExportChunk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrRecoveryRequired
	}
	s, ok, e := f.lookupExport(ctx, c)
	if e != nil {
		return nil, e
	}
	if !ok || s.State != "prepared" {
		return nil, ErrRecoveryRequired
	}
	if f.exportLease != nil {
		return nil, ErrExportBusy
	}
	if (role != "root" && role != "data") || index < 0 {
		return nil, ErrInvalid
	}
	disk := c.Source.Root
	if role == "data" {
		disk = c.Source.Data
	}
	if index > (disk.Bytes-1)/snapshotexport.ChunkBytes {
		return nil, ErrInvalid
	}
	offset := index * snapshotexport.ChunkBytes
	length := min(snapshotexport.ChunkBytes, disk.Bytes-offset)
	done := make(chan struct{})
	f.exportLease = done
	workCtx, cancel := context.WithCancel(ctx)
	stop := func() bool { return false }
	if f.ctx != nil {
		stop = context.AfterFunc(f.ctx, cancel)
	}
	f.mu.Unlock()
	b, e := readExportChunk(workCtx, f.p.Workspace, c, role, offset, length)
	cancel()
	stop()
	f.mu.Lock()
	if e == nil && !f.closed {
		current, found, err := f.lookupExport(ctx, c)
		if err != nil {
			e = err
		} else if !found || current.State != "prepared" {
			e = ErrRecoveryRequired
		}
	} else if e == nil {
		e = ErrRecoveryRequired
	}
	if e != nil {
		f.exportLease = nil
		close(done)
		return nil, e
	}
	chunk := &ExportChunk{Bytes: b, SHA256: exportBytesHash(b)}
	chunk.close = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.exportLease == done {
			f.exportLease = nil
			close(done)
		}
	}
	return chunk, nil
}

func (f *PersistentFleet) exportUsage() (int64, error) {
	rs, e := readExports(f.p.Workspace)
	if e != nil {
		return 0, e
	}
	var used int64
	for _, r := range rs {
		if r.State != "released" {
			used += r.Command.StagingMiB
		}
	}
	return used, nil
}

type exportSeal struct {
	CommandSHA256 string           `json:"command_sha256"`
	Root          retainedDiskSeal `json:"root"`
	Data          retainedDiskSeal `json:"data"`
}
