package nodeclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Node security floor, slice A2 of docs/design/release-anti-rollback.md (REL-05),
// report only.
//
// security-floor.json in the agent state directory records the highest release
// security epoch that has run on this node. The node agent compares its compiled
// epoch (securityepoch.Current) with the file and reports the result. In this slice it
// never refuses to start: a refusal it would make is logged and reported in the
// heartbeat. Enforcement (A4) needs the override of design §3.3 (Q2).
//
// The agent raises the file to its own epoch, and never lowers it, only when no node
// service upgrade is in its window (§3.2): while service-upgrade-pending.json (INS-01
// §3.7) exists without a valid completion report, the agent checks but does not raise.
// INS-01 treats a pending file in any form, even empty or undecodable, as reopened, so
// such a file defers the raise too. An automatic rollback of that upgrade therefore
// never meets a raised floor.

// SecurityFloorFile is the floor record in the agent state directory.
const SecurityFloorFile = "security-floor.json"

// ServiceUpgradePendingFile is INS-01's pending upgrade record (§3.7). This slice
// only reads it.
const ServiceUpgradePendingFile = "service-upgrade-pending.json"

// SecurityFloorCapability is the optional heartbeat capability that reports the
// agent's compiled epoch and its floor (securityepoch.Report).
const SecurityFloorCapability = securityepoch.CapabilityKey

type securityFloorRecord struct {
	Version int `json:"version"`
	Epoch   int `json:"epoch"`
}

// SecurityFloorStatus is one observation of the node floor.
type SecurityFloorStatus struct {
	// Epoch is the agent's compiled security epoch.
	Epoch int
	// Floor is the floor after this observation: the file's epoch, 0 when there is no
	// file, or the raised value. It is meaningless when Unreadable is set.
	Floor int
	// Unreadable means a floor file exists but is not a valid record. The agent does
	// not replace it, and an enforcing agent would refuse.
	Unreadable bool
	// Deferred means a raise was due but a pending upgrade record defers it.
	Deferred bool
	// Raised means this observation wrote a higher floor.
	Raised bool
}

// WouldRefuse reports whether an enforcing agent (slice A4) would refuse to start.
func (s SecurityFloorStatus) WouldRefuse() bool { return s.Unreadable || s.Epoch < s.Floor }

// Message is the one log line for a refusal the agent would make, or "".
func (s SecurityFloorStatus) Message() string {
	switch {
	case s.Unreadable:
		return fmt.Sprintf("security floor: %s is unreadable; an enforcing node agent at security epoch %d would refuse to start (report only, REL-05 A2)", SecurityFloorFile, s.Epoch)
	case s.Epoch < s.Floor:
		return fmt.Sprintf("security floor: node agent security epoch %d is below this node's floor %d; an enforcing node agent would refuse to start (report only, REL-05 A2)", s.Epoch, s.Floor)
	}
	return ""
}

// capability is the heartbeat form. Its floor is null when the file is unreadable.
func (s SecurityFloorStatus) capability() securityepoch.Report {
	r := securityepoch.Report{Version: 1, Epoch: s.Epoch}
	if !s.Unreadable {
		floor := s.Floor
		r.Floor = &floor
	}
	return r
}

var errSecurityFloorRecord = errors.New("invalid security floor record")

func encodeSecurityFloor(epoch int) ([]byte, error) {
	if epoch < 0 || epoch > securityepoch.MaxEpoch {
		return nil, errSecurityFloorRecord
	}
	b, e := json.Marshal(securityFloorRecord{Version: 1, Epoch: epoch})
	if e != nil {
		return nil, e
	}
	return append(b, '\n'), nil
}

// readSecurityFloorAt returns the floor, or 0 without error when there is no
// file. A file that exists but is not the canonical record is an error, never
// "absent". It is read below the pinned state directory (SEC-90 slice 3).
func readSecurityFloorAt(root *os.File) (int, error) {
	data, e := readStateSecretAt(root, SecurityFloorFile)
	if errors.Is(e, os.ErrNotExist) {
		return 0, nil
	}
	if e != nil {
		return 0, errSecurityFloorRecord
	}
	var r securityFloorRecord
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF || r.Version != 1 {
		return 0, errSecurityFloorRecord
	}
	canonical, e := encodeSecurityFloor(r.Epoch)
	if e != nil || !bytes.Equal(canonical, data) {
		return 0, errSecurityFloorRecord
	}
	return r.Epoch, nil
}

// upgradeWindowOpenAt reports whether a pending upgrade record defers a raise:
// only a valid terminal report can close an existing window. The record is
// checked and read below the pinned state directory.
func upgradeWindowOpenAt(root *os.File) bool {
	if _, e := lstatJournalAt(root, ServiceUpgradePendingFile); errors.Is(e, os.ErrNotExist) {
		return false
	}
	data, e := readStateSecretAt(root, ServiceUpgradePendingFile)
	if e != nil {
		return true
	}
	_, completed := upgradegrant.ParseTerminal(data)
	return !completed
}

// securityFloorBeforeRename, when set (tests only), runs after the temporary record
// is written and synced and before the rename; its error stands for a crash there.
var securityFloorBeforeRename func() error

var errFloorDeferred = errors.New("upgrade window opened before floor publication")

// writeSecurityFloorAt installs the record atomically below the pinned state
// directory: a crash leaves the old record or the new one, never a partial
// file.
func writeSecurityFloorAt(root *os.File, epoch int) error {
	data, e := encodeSecurityFloor(epoch)
	if e != nil {
		return e
	}
	return replaceStateRecordAt(root, ".security-floor-*", SecurityFloorFile, data, func() error {
		if securityFloorBeforeRename != nil {
			if err := securityFloorBeforeRename(); err != nil {
				return err
			}
		}
		// Sync may block. Check again under the same directory pin. The service
		// owner must still exclude concurrent changes through rename.
		if upgradeWindowOpenAt(root) {
			return errFloorDeferred
		}
		return nil
	})
}

// observeSecurityFloor checks the compiled epoch against the floor and raises the
// floor when that is due and allowed. It never lowers the floor and never replaces an
// unreadable file. An error means the raise could not be written; the status still
// describes the floor before the attempt. The floor, the pending upgrade record and
// the raise are read and written below the state directory, pinned once (SEC-90
// slice 3); a state directory that cannot be pinned leaves the floor unreadable.
func observeSecurityFloor(dir string, epoch int) (SecurityFloorStatus, error) {
	s := SecurityFloorStatus{Epoch: epoch}
	root, e := pinStateRoot(dir)
	if e != nil {
		s.Unreadable = true
		return s, fmt.Errorf("security floor not read: %w", e)
	}
	defer root.Close()
	floor, e := readSecurityFloorAt(root)
	if e != nil {
		s.Unreadable = true
		return s, nil
	}
	s.Floor = floor
	if epoch <= floor {
		return s, nil
	}
	if upgradeWindowOpenAt(root) {
		s.Deferred = true
		return s, nil
	}
	if e = writeSecurityFloorAt(root, epoch); e != nil {
		if errors.Is(e, errFloorDeferred) {
			s.Deferred = true
			return s, nil
		}
		return s, fmt.Errorf("security floor not raised: %w", e)
	}
	s.Floor, s.Raised = epoch, true
	return s, nil
}

// SecurityFloor observes the node floor at the agent's compiled epoch, raising it if
// due (see the package comment above). The service command calls it at start, and
// every heartbeat calls it again, so a raise deferred by a pending upgrade happens on
// the first heartbeat cycle after the upgrade completes.
func (c *Client) SecurityFloor() (SecurityFloorStatus, error) {
	c.mu.Lock()
	closed := c.lock == nil
	c.mu.Unlock()
	if closed {
		return SecurityFloorStatus{}, errors.New("client closed")
	}
	return observeSecurityFloor(c.cfg.StateDirectory, c.securityEpoch())
}

// securityEpoch is the compiled epoch, or the test override.
func (c *Client) securityEpoch() int {
	if c.epochOverride != nil {
		return *c.epochOverride
	}
	return securityepoch.Current
}
