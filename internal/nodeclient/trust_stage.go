package nodeclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Node-local trust staging (OPS-05 K3; owner decision 2026-12-05, K4 Q4: a
// new node CA reaches a node only through a node-local operator command, and
// nodes never fetch trust roots). shapebox node trust-stage runs these as root
// on the node. The tool writes node-ca.pem and the rebind record; it never
// writes identity.json and never reads the node's key. The node agent binds
// the new file at its next open (rebindNodeTrust).
//
// Plan, then apply: TrustStagePlanFor computes the new set and its SHA-256,
// and TrustStageApply writes it only when the caller passes that SHA-256.
//
// Not built here: the INS-01 upgrade journal and chain (U3a,
// docs/design/node-service-upgrade.md §7.3). The installer's plan still pins
// the original node-ca.pem bytes and the completion records its inode.
// Even a byte-exact unstage can leave a different inode and block teardown
// and installer replay (docs/operator/nodes.md, "Node trust set").

// TrustStageError is a typed refusal of the trust-stage tool.
type TrustStageError struct{ Reason string }

func (e *TrustStageError) Error() string { return "trust-stage refused: " + e.Reason }

// Is matches two refusals with the same reason.
func (e *TrustStageError) Is(target error) bool {
	t, ok := target.(*TrustStageError)
	return ok && t.Reason == e.Reason
}

func trustStageRefusal(reason string) error { return &TrustStageError{Reason: reason} }

var (
	// ErrTrustStageDrift: node-ca.pem differs from the hash the agent bound,
	// and no rebind record of this tool explains it.
	ErrTrustStageDrift = trustStageRefusal("node_ca_file_drift")
	// ErrTrustStagePending: an earlier apply is not yet bound by the agent.
	// Restart the node agent first.
	ErrTrustStagePending = trustStageRefusal("rebind_pending")
	// ErrTrustStageRecord: the rebind record is unreadable or does not fit
	// the bound hash.
	ErrTrustStageRecord = trustStageRefusal("rebind_record_mismatch")
	// ErrTrustStageNoUnstage: unstage needs the latest step to be a stage.
	ErrTrustStageNoUnstage = trustStageRefusal("nothing_to_unstage")
	// ErrTrustStagePlanChanged: the SHA-256 passed to apply is not the
	// plan's.
	ErrTrustStagePlanChanged = trustStageRefusal("plan_changed")
	// ErrTrustStageBusy means a cooperating operation holds the CA directory.
	ErrTrustStageBusy = trustStageRefusal("configuration_busy")
	// ErrTrustStageInput: the step's input is missing or invalid.
	ErrTrustStageInput = trustStageRefusal("invalid_input")
)

// TrustStageRequest is one trust step on one node.
type TrustStageRequest struct {
	// NodeCAFile is the node's node-ca.pem on the host (an installed node:
	// /etc/shapebox-services/node-ca.pem, not the credential copy).
	NodeCAFile string
	// StateDirectory is the agent state directory on the host.
	StateDirectory string
	Step           string
	// CAPEM is the CA certificate to add (stage).
	CAPEM []byte
	// SPKISHA256 names the member to demote or drop (hex).
	SPKISHA256 string
	Now        time.Time
}

// TrustStagePlan is what an apply would write.
type TrustStagePlan struct {
	Step       string `json:"step"`
	FromSHA256 string `json:"from_sha256"`
	ToSHA256   string `json:"to_sha256"`
	// Members is the new set, as the agent will report it.
	Members []nodepki.NodeCATrustReportItem `json:"members"`
	// InstalledIssuer is the SPKI identity of the installed certificate's
	// CA, "" when the node has no certificate.
	InstalledIssuer string `json:"installed_issuer_spki_sha256"`
	// Removed is the history of CAs that left the active role, after this
	// step.
	Removed []string `json:"removed_spki_sha256"`
	// AlreadyApplied is set when the file already holds this plan's set and
	// only the agent's rebind (its next open) is outstanding.
	AlreadyApplied bool `json:"already_applied"`

	from, to []byte
	history  []string
}

// trustStageDirs are the two directories the tool reads and writes, each
// pinned once per run without following a final symlink (SEC-90 slice 4):
// the agent's state directory (identity.json, the rebind record) and the
// directory of node-ca.pem. Every read, the temporary file, its rename and
// the directory barrier act below these descriptors, so an exchange of
// either directory after the pin cannot redirect the tool. There is no
// fallback to a path: without openat2 the tool refuses.
type trustStageDirs struct {
	state, ca *os.File
	// stateStat is the pinned state directory's fstat: its owner is the
	// rebind record's.
	stateStat unix.Stat_t
}

func (d *trustStageDirs) Close() {
	if d.state != nil {
		d.state.Close()
	}
	if d.ca != nil {
		d.ca.Close()
	}
}

// pinTrustStageDir opens path as a directory without following a final
// symlink and without blocking. The path above it resolves as before.
func pinTrustStageDir(path string) (*os.File, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: e}
	}
	dir := os.NewFile(uintptr(fd), path)
	if stateRootOpenedHook != nil {
		stateRootOpenedHook(dir)
	}
	return dir, nil
}

// errTrustStageStateDirectory refuses a state directory that is not a
// private directory (or a symlink in its place).
var errTrustStageStateDirectory = errors.New("agent state directory must be a private directory")

// pinTrustStage pins the state directory, checked on its descriptor as the
// tool checked it by path (a directory closed to group and other, of any
// owner), and the directory of node-ca.pem.
func pinTrustStage(req TrustStageRequest) (*trustStageDirs, error) {
	if !filepath.IsAbs(req.NodeCAFile) || !filepath.IsAbs(req.StateDirectory) {
		return nil, ErrTrustStageInput
	}
	state, err := pinTrustStageDir(req.StateDirectory)
	if err != nil {
		return nil, errTrustStageStateDirectory
	}
	d := &trustStageDirs{state: state}
	if d.stateStat, err = journalStat(state); err != nil || d.stateStat.Mode&syscall.S_IFMT != syscall.S_IFDIR || d.stateStat.Mode&0o077 != 0 {
		d.Close()
		return nil, errTrustStageStateDirectory
	}
	if d.ca, err = pinTrustStageDir(filepath.Dir(req.NodeCAFile)); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// readOwnedPrivateAt reads the private regular file name (no symlink, no
// group or other bits) below the pinned directory dir, which may belong to
// another user, bounded: checked without following, opened once with
// openat2 below dir, and refused unless the descriptor is the inode the
// check saw.
func readOwnedPrivateAt(dir *os.File, name string, limit int) ([]byte, unix.Stat_t, error) {
	path := filepath.Join(dir.Name(), name)
	before, err := lstatJournalAt(dir, name)
	if err != nil {
		return nil, before, err
	}
	if before.Mode&syscall.S_IFMT != syscall.S_IFREG || before.Mode&0o077 != 0 {
		return nil, before, errors.New("must be a private regular file: " + path)
	}
	f, err := openJournalAt(dir, name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, before, err
	}
	defer f.Close()
	after, err := journalStat(f)
	if err != nil || after.Dev != before.Dev || after.Ino != before.Ino {
		return nil, before, errors.New("file changed while opening: " + path)
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, before, errors.New("file exceeds bound: " + path)
	}
	return b, after, nil
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// trustStageInputs reads the node-ca.pem, the agent's bound state and the
// rebind record.
type trustStageInputs struct {
	file     []byte
	fileStat unix.Stat_t
	state    state
	record   *NodeCARebind
}

// readTrustStageInputs reads the inputs below the pinned directories.
func readTrustStageInputs(req TrustStageRequest, d *trustStageDirs) (trustStageInputs, error) {
	var in trustStageInputs
	var err error
	if in.file, in.fileStat, err = readOwnedPrivateAt(d.ca, filepath.Base(req.NodeCAFile), nodepki.MaxPEMBytes); err != nil {
		return in, err
	}
	raw, _, err := readOwnedPrivateAt(d.state, "identity.json", 1<<20)
	if err != nil {
		return in, errors.New("installed node identity required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&in.state) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return in, errors.New("invalid node state")
	}
	recordRaw, _, err := readOwnedPrivateAt(d.state, NodeCARebindFile, 4*nodepki.MaxPEMBytes)
	if err == nil {
		r, e := DecodeNodeCARebind(recordRaw)
		if e != nil {
			return in, ErrTrustStageRecord
		}
		in.record = &r
	} else if !errors.Is(err, os.ErrNotExist) {
		return in, err
	}
	return in, nil
}

// history returns the CAs that left the active role before the next step,
// from the rebind record. current is the set the agent has bound.
func trustHistory(rec *NodeCARebind, bound string, current *nodepki.NodeTrust) ([]string, error) {
	if rec == nil {
		return []string{}, nil
	}
	h := slices.Clone(rec.Removed)
	switch {
	case rec.ToSHA256 == bound:
		// The agent bound the record's set: add what its step removed.
		if rec.Step == nodepki.NodeTrustStepDemote || rec.Step == nodepki.NodeTrustStepDrop {
			prev, err := nodepki.ParseNodeTrust(rec.FromSet)
			if err != nil {
				return nil, ErrTrustStageRecord
			}
			for _, m := range prev.Members {
				now, ok := current.Member(m.ID.SPKISHA256)
				if m.Role == nodepki.NodeTrustActive && (!ok || now.Role != nodepki.NodeTrustActive) {
					id := hex.EncodeToString(m.ID.SPKISHA256[:])
					if !slices.Contains(h, id) {
						h = append(h, id)
					}
				}
			}
		}
	case rec.FromSHA256 == bound:
		// An earlier apply wrote its record but not the file: its history
		// is still the prior one.
	default:
		return nil, ErrTrustStageRecord
	}
	slices.Sort(h)
	return h, nil
}

func identities(h []string) [][32]byte {
	return NodeCARebind{Removed: h}.RemovedIdentities()
}

// TrustStagePlanFor computes the step without writing anything.
func TrustStagePlanFor(req TrustStageRequest) (TrustStagePlan, error) {
	d, err := pinTrustStage(req)
	if err != nil {
		return TrustStagePlan{}, err
	}
	defer d.Close()
	return trustStagePlanAt(req, d)
}

// trustStagePlanAt is TrustStagePlanFor below the pinned directories.
func trustStagePlanAt(req TrustStageRequest, d *trustStageDirs) (TrustStagePlan, error) {
	in, err := readTrustStageInputs(req, d)
	if err != nil {
		return TrustStagePlan{}, err
	}
	bound, fileHash := in.state.NodeCAHash, sha256Hex(in.file)
	fromBytes := in.file
	pending := false
	if fileHash != bound {
		// Only a record of this tool, not yet bound by the agent, explains
		// a changed file.
		if in.record == nil || in.record.FromSHA256 != bound || in.record.ToSHA256 != fileHash || sha256Hex(in.record.FromSet) != bound {
			return TrustStagePlan{}, ErrTrustStageDrift
		}
		fromBytes, pending = in.record.FromSet, true
	}
	// Before the agent binds an earlier apply, only a repeat of it is
	// allowed; anything else is rebind_pending.
	fail := func(e error) (TrustStagePlan, error) {
		if pending {
			return TrustStagePlan{}, ErrTrustStagePending
		}
		return TrustStagePlan{}, e
	}
	from, err := nodepki.ParseNodeTrust(fromBytes)
	if err != nil {
		return fail(errors.New("invalid node trust set"))
	}
	var history []string
	if pending {
		history = slices.Clone(in.record.Removed)
	} else if history, err = trustHistory(in.record, bound, from); err != nil {
		return fail(err)
	}
	issuer, err := InstalledIssuer(from, in.state.CertificatePEM)
	if err != nil {
		return fail(err)
	}
	var to *nodepki.NodeTrust
	var toBytes []byte
	switch req.Step {
	case nodepki.NodeTrustStepStage:
		active := 0
		for _, m := range from.Members {
			if m.Role == nodepki.NodeTrustActive {
				active++
			}
		}
		if active >= nodepki.MaxNodeTrustMembers {
			return fail(nodepki.ErrTrustSetFull)
		}
		cert, e := nodepki.ParseCA(req.CAPEM)
		if e != nil {
			return fail(ErrTrustStageInput)
		}
		id, e := nodepki.IdentityOf(cert)
		if e != nil {
			return fail(ErrTrustStageInput)
		}
		to = &nodepki.NodeTrust{Format: nodepki.NodeTrustFormat2}
		for _, m := range from.Members {
			if m.Role == nodepki.NodeTrustActive {
				to.Members = append(to.Members, m)
			}
		}
		to.Members = append(to.Members, nodepki.NodeTrustMember{Role: nodepki.NodeTrustActive, Certificate: cert, ID: id})
	case nodepki.NodeTrustStepDemote, nodepki.NodeTrustStepDrop:
		b, e := hex.DecodeString(req.SPKISHA256)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != req.SPKISHA256 {
			return fail(ErrTrustStageInput)
		}
		to = &nodepki.NodeTrust{Format: nodepki.NodeTrustFormat2}
		found := false
		for _, m := range from.Members {
			if bytes.Equal(m.ID.SPKISHA256[:], b) {
				found = true
				if req.Step == nodepki.NodeTrustStepDrop {
					continue
				}
				m.Role = nodepki.NodeTrustRecoveryOnly
			}
			to.Members = append(to.Members, m)
		}
		if !found {
			return fail(ErrTrustStageInput)
		}
	case nodepki.NodeTrustStepUnstage:
		// Return byte for byte to the set before the latest stage.
		rec := in.record
		if pending || rec == nil || rec.Step != nodepki.NodeTrustStepStage || rec.ToSHA256 != bound {
			return fail(ErrTrustStageNoUnstage)
		}
		toBytes = rec.FromSet
		if to, err = nodepki.ParseNodeTrust(toBytes); err != nil {
			return fail(ErrTrustStageRecord)
		}
	default:
		return fail(nodepki.ErrTrustStepUnknown)
	}
	err = nodepki.CheckNodeTrustStep(req.Step, from, to, nodepki.NodeTrustStepCheck{InstalledIssuer: issuer, Removed: identities(history), Now: req.Now})
	if err == nil && toBytes == nil {
		toBytes = to.Encode()
		// Re-parse the bytes the agent will read.
		to, err = nodepki.ParseNodeTrust(toBytes)
	}
	if err != nil {
		return fail(err)
	}
	if pending && sha256Hex(toBytes) != fileHash {
		return fail(nil)
	}
	toHash := sha256Hex(toBytes)
	report := to.Report(sha256.Sum256(toBytes), issuer)
	p := TrustStagePlan{Step: req.Step, FromSHA256: sha256Hex(fromBytes), ToSHA256: toHash, Members: report.Members, InstalledIssuer: report.InstalledIssuerSPKISHA256, Removed: history, AlreadyApplied: pending, from: fromBytes, to: toBytes, history: history}
	if req.Step == nodepki.NodeTrustStepDemote || req.Step == nodepki.NodeTrustStepDrop {
		for _, m := range from.Members {
			if n, ok := to.Member(m.ID.SPKISHA256); m.Role == nodepki.NodeTrustActive && (!ok || n.Role != nodepki.NodeTrustActive) {
				if id := hex.EncodeToString(m.ID.SPKISHA256[:]); !slices.Contains(p.Removed, id) {
					p.Removed = append(slices.Clone(p.Removed), id)
					slices.Sort(p.Removed)
				}
			}
		}
	}
	return p, nil
}

// Use the same configuration directory lock as forwarding and upgrade
// review. The caller closes the pinned directory after both syncs or
// after a refusal, including a re-plan that discovers a completed step.
func lockTrustStageDirectory(dir *os.File) error {
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return ErrTrustStageBusy
		}
		return &os.PathError{Op: "flock", Path: dir.Name(), Err: err}
	}
	return nil
}

// TrustStageApply re-plans and, when the plan's to_sha256 equals toSHA256,
// writes the rebind record and then node-ca.pem, each atomically. A crash
// between the two leaves the old file, which the agent keeps using, and a
// record the next run replaces. Both directories are pinned once, and the
// plan, its inputs and both writes act below the same descriptors.
func TrustStageApply(req TrustStageRequest, toSHA256 string) (TrustStagePlan, error) {
	return trustStageApply(req, toSHA256, false)
}

// TrustStageApplyNamed is the operator command. If teardown moved either
// directory between opening the pins and acquiring the configuration lock,
// refuse before reading the old identity or publishing into an archive.
func TrustStageApplyNamed(req TrustStageRequest, toSHA256 string) (TrustStagePlan, error) {
	return trustStageApply(req, toSHA256, true)
}

func trustStageApply(req TrustStageRequest, toSHA256 string, requireNames bool) (TrustStagePlan, error) {
	d, err := pinTrustStage(req)
	if err != nil {
		return TrustStagePlan{}, err
	}
	defer d.Close()
	if err := lockTrustStageDirectory(d.ca); err != nil {
		return TrustStagePlan{}, err
	}
	if requireNames && !trustStageNamesMatch(d) {
		return TrustStagePlan{}, ErrTrustStageDrift
	}
	p, err := trustStagePlanAt(req, d)
	if err != nil {
		return TrustStagePlan{}, err
	}
	if p.ToSHA256 != toSHA256 {
		return TrustStagePlan{}, ErrTrustStagePlanChanged
	}
	if p.AlreadyApplied {
		return p, nil
	}
	in, err := readTrustStageInputs(req, d)
	if err != nil {
		return TrustStagePlan{}, err
	}
	rec := NodeCARebind{Version: NodeCARebindVersion, Step: p.Step, FromSHA256: p.FromSHA256, ToSHA256: p.ToSHA256, FromSet: p.from, Removed: p.history, RecordedAt: req.Now.UTC()}
	raw, err := json.Marshal(rec)
	if err != nil {
		return TrustStagePlan{}, err
	}
	if err = writeReplaceAt(d.state, NodeCARebindFile, raw, 0600, int(d.stateStat.Uid), int(d.stateStat.Gid)); err != nil {
		return TrustStagePlan{}, err
	}
	if err = writeReplaceAt(d.ca, filepath.Base(req.NodeCAFile), p.to, os.FileMode(in.fileStat.Mode&0o777), int(in.fileStat.Uid), int(in.fileStat.Gid)); err != nil {
		return TrustStagePlan{}, err
	}
	return p, nil
}

// writeReplaceAt writes data to a new file beside name, below the pinned
// directory dir, with the given mode and owner, syncs it, renames it over
// name and syncs the directory: the steps and order of the path writer it
// replaces (os.CreateTemp's pattern and mode 0600, chmod, chown, write,
// fsync, close, rename, directory fsync), each relative to dir. The
// temporary name is removed on every return.
func writeReplaceAt(dir *os.File, name string, data []byte, mode os.FileMode, uid, gid int) error {
	temporary, f, err := createStateTempAt(dir, ".trust-stage-*")
	if err != nil {
		return err
	}
	defer unlinkJournalAt(dir, temporary)
	if err = f.Chmod(mode); err == nil {
		switch {
		case os.Geteuid() == 0:
			// Root keeps the owner of the replaced file (node-ca.pem) or of
			// the state directory (the record, which the agent reads as its
			// own file).
			err = f.Chown(uid, gid)
		case uid != os.Geteuid():
			err = errors.New("trust-stage must run as root to write another user's file")
		}
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = syncJournal(f)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = renameJournalAt(dir, temporary, name); err != nil {
		return err
	}
	return syncJournal(dir)
}
