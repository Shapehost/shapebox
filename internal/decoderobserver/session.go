// Package decoderobserver sends verified helper receipts to a separately
// provisioned supervisor. It opens no listener and grants no import authority.
package decoderobserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

var errSession = errors.New("invalid decoder observation")

// Session is single-use. The caller owns both streams, including closing
// the sending end after durable journal publication, or on any failure.
// Only the supervisor can accept the final journal after EOF.
type Session struct {
	mu       sync.Mutex
	wire     *transport
	next     string
	spec     hostruntime.PublicationRestoreSpec
	selected localhelper.RuntimePublicationRestoreWriteAck
}

// Open pins one gzip extent in the reviewed mixed manifest before waiting
// for ready. Review inputs are never sent on this channel.
func Open(in Reader, out Writer, deadline time.Time, cmd machines.Command, manifest []byte, role string, index int64) (*Session, error) {
	spec, err := cmd.PublicationRestoreSpec()
	if err != nil || spec.Source.EffectiveManifestVersion() != 2 || len(manifest) > snapshotexport.MaxJSONBytes || index < 0 {
		return nil, errSession
	}
	sum := sha256.Sum256(manifest)
	if hex.EncodeToString(sum[:]) != spec.Source.PublicationManifestSHA256 {
		return nil, errSession
	}
	m, err := snapshotexport.DecodeV2(bytes.NewReader(manifest))
	if err != nil {
		return nil, errSession
	}
	canonical, err := m.Canonical()
	source := spec.Source.SourceSpec()
	if err != nil || !bytes.Equal(canonical, manifest) || m.ProjectID != source.ProjectID || m.SnapshotID != source.SnapshotID || m.SourceManifestSHA256 != source.SourceManifestSHA256 ||
		m.Root.Bytes != source.Root.Bytes || m.Root.SHA256 != source.Root.SHA256 || m.Data.Bytes != source.Data.Bytes || m.Data.SHA256 != source.Data.SHA256 {
		return nil, errSession
	}
	disk := m.Root
	if role == "data" {
		disk = m.Data
	} else if role != "root" {
		return nil, errSession
	}
	if index >= int64(len(disk.Extents)) || disk.Extents[index].Encoding != "gzip" {
		return nil, errSession
	}
	hasRaw := false
	for _, d := range []snapshotexport.DiskV2{m.Root, m.Data} {
		for _, e := range d.Extents {
			if e.Encoding == "raw" {
				hasRaw = true
				break
			}
		}
	}
	if !hasRaw {
		return nil, errSession
	}
	extent := disk.Extents[index]
	selected := localhelper.RuntimePublicationRestoreWriteAck{CommandSHA256: cmd.SHA256(), Role: role, Index: index, Bytes: extent.Length, SHA256: extent.SHA256}
	// The command owns nested pointers. Keep the reviewed specification
	// independent of subsequent changes to the caller's command.
	raw, err := json.Marshal(spec)
	var frozen hostruntime.PublicationRestoreSpec
	if err != nil || json.Unmarshal(raw, &frozen) != nil || !frozen.Valid() {
		return nil, errSession
	}
	wire, err := newTransport(in, out, deadline)
	if err != nil {
		return nil, err
	}
	if err = wire.exchange("ready", selected.CommandSHA256, nil); err != nil {
		return nil, err
	}
	return &Session{wire: wire, next: "begin", spec: frozen, selected: selected}, nil
}

// Begin accepts only the receiving status for this command.
func (s *Session) Begin(status hostruntime.PublicationImportStatus) error {
	return s.send("begin", "write", status, status.State == "receiving" && status.ValidFor(s.spec))
}

// Write accepts only the selected verified helper acknowledgement.
func (s *Session) Write(ack localhelper.RuntimePublicationRestoreWriteAck) error {
	return s.send("write", "seal", ack, ack == s.selected)
}

// Seal waits for the prepared status acknowledgement before journal commit.
func (s *Session) Seal(status hostruntime.PublicationImportStatus) error {
	return s.send("seal", "", status, status.State == "prepared" && status.ValidFor(s.spec))
}

func (s *Session) send(boundary, next string, receipt any, valid bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	expected := s.next
	s.next = ""
	if !valid || boundary != expected {
		return errSession
	}
	frame, err := json.Marshal(struct {
		Boundary string `json:"boundary"`
		Receipt  any    `json:"receipt"`
	}{boundary, receipt})
	if err != nil {
		return errSession
	}
	if err = s.wire.exchange(boundary, s.selected.CommandSHA256, append(frame, '\n')); err != nil {
		return err
	}
	s.next = next
	return nil
}
