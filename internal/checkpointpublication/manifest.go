// Package checkpointpublication exercises the durable checkpoint format offline.
// It has no production caller, export authorization, encryption or fencing.
// The separate marker experiment grants no launch authority. Use only synthetic inputs and a private test backend.
package checkpointpublication

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

var ErrProtectionUnsupported = errors.New("durable_protection_unsupported")

var ErrInvalid = errors.New("invalid checkpoint publication")
var publicationDigest = regexp.MustCompile("^[0-9a-f]{64}$")
var acknowledgementID = regexp.MustCompile("^[0-9a-f]{32}$")

// Evidence is supplied independently of the object store. The acknowledgement
// identifies a synthetic fixture only. It grants no access to a live guest.
type Evidence struct {
	Local               checkpoint.Manifest
	LocalManifestSHA256 string
	SuspendResultSHA256 string
	KVMPlatformSHA256   string
	AcknowledgementID   string
}
type Protection struct {
	Mode              string `json:"mode"`
	AcknowledgementID string `json:"acknowledgement_id"`
}
type Uploader struct {
	NodeID               string `json:"node_id"`
	NodeGenerationSHA256 string `json:"node_generation_sha256"`
}
type Artifacts struct {
	Root   snapshotexport.Disk `json:"root"`
	Data   snapshotexport.Disk `json:"data"`
	Memory snapshotexport.Disk `json:"memory"`
	State  snapshotexport.Disk `json:"state"`
}
type Manifest struct {
	Version             int        `json:"version"`
	Kind                string     `json:"kind"`
	ProjectID           string     `json:"project_id"`
	MachineID           string     `json:"machine_id"`
	CheckpointID        string     `json:"checkpoint_id"`
	MachineGeneration   int64      `json:"machine_generation"`
	LocalManifestSHA256 string     `json:"local_manifest_sha256"`
	LocalManifestBytes  int        `json:"local_manifest_bytes"`
	SuspendResultSHA256 string     `json:"suspend_result_sha256"`
	Class               Class      `json:"class"`
	ClassSHA256         string     `json:"class_sha256"`
	Codec               string     `json:"codec"`
	Protection          Protection `json:"protection"`
	Artifacts           Artifacts  `json:"artifacts"`
	UploadedBy          Uploader   `json:"uploaded_by"`
}

func sumBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func (e Evidence) header() (Manifest, []byte, error) {
	m := e.Local
	class, err := ClassFor(m, e.KVMPlatformSHA256)
	if err != nil || !m.Valid() || m.Source.NetworkMode != "isolated_no_nic" ||
		!publicationDigest.MatchString(e.SuspendResultSHA256) || !acknowledgementID.MatchString(e.AcknowledgementID) {
		return Manifest{}, nil, ErrInvalid
	}
	raw, err := json.Marshal(m.Canonical())
	if err != nil || len(raw) > checkpoint.MaxManifestBytes || sumBytes(raw) != e.LocalManifestSHA256 {
		return Manifest{}, nil, ErrInvalid
	}
	return Manifest{Version: 1, Kind: "durable-execution-checkpoint", ProjectID: m.Source.ProjectID,
		MachineID: m.Source.MachineID, CheckpointID: m.CheckpointID, MachineGeneration: m.Source.Generation,
		LocalManifestSHA256: e.LocalManifestSHA256, LocalManifestBytes: len(raw), SuspendResultSHA256: e.SuspendResultSHA256,
		Class: class, ClassSHA256: class.SHA256(), Codec: snapshotexport.Format, Protection: Protection{"none", e.AcknowledgementID},
		UploadedBy: Uploader{m.Source.NodeID, m.Source.NodeGenerationSHA256}}, raw, nil
}

// Reuse the disk-pair codec for the second pair without changing role names
// on the wire. Always check the original role before translating it.
func relabel(d snapshotexport.Disk, from, to string) (snapshotexport.Disk, error) {
	d.Extents = slices.Clone(d.Extents)
	for i := range d.Extents {
		if d.Extents[i].Role != from {
			return snapshotexport.Disk{}, ErrInvalid
		}
		d.Extents[i].Role = to
	}
	return d, nil
}

func (m Manifest) pairs(e Evidence) ([2]snapshotexport.Manifest, error) {
	var pairs [2]snapshotexport.Manifest
	a, b := m.Artifacts, e.Local.Artifacts
	for _, p := range []struct {
		disk snapshotexport.Disk
		pin  checkpoint.Artifact
	}{
		{a.Root, b.Root}, {a.Data, b.Data}, {a.Memory, b.Memory}, {a.State, b.State},
	} {
		if p.disk.Bytes != p.pin.Bytes || p.disk.SHA256 != p.pin.SHA256 {
			return pairs, ErrInvalid
		}
	}
	memory, err := relabel(a.Memory, "memory", "root")
	if err != nil {
		return pairs, err
	}
	state, err := relabel(a.State, "state", "data")
	if err != nil {
		return pairs, err
	}
	for i, disks := range [2][2]snapshotexport.Disk{{a.Root, a.Data}, {memory, state}} {
		pairs[i] = snapshotexport.Manifest{Version: 1, Format: snapshotexport.Format, ChunkBytes: snapshotexport.ChunkBytes,
			ProjectID: m.ProjectID, SnapshotID: m.CheckpointID, SourceManifestSHA256: m.LocalManifestSHA256, Root: disks[0], Data: disks[1]}
		if pairs[i].Validate() != nil {
			return pairs, ErrInvalid
		}
	}
	return pairs, nil
}

// DecodeManifest checks the external pin before decoding, then requires the
// sole canonical encoding of the independently reconstructed header and maps.
func DecodeManifest(raw []byte, pin string, e Evidence) (Manifest, error) {
	if len(raw) == 0 || len(raw) > snapshotexport.MaxJSONBytes || sumBytes(raw) != pin {
		return Manifest{}, ErrInvalid
	}
	expected, _, err := e.header()
	if err != nil {
		return Manifest{}, err
	}
	// The only data we cannot derive from the independent evidence is
	// the extent map. Do not let a compact array of empty objects allocate
	// an unbounded slice of typed extents before checking its cardinality.
	type diskMap struct {
		Extents json.RawMessage `json:"extents"`
	}
	var maps struct {
		Protection Protection                                  `json:"protection"`
		Artifacts  struct{ Root, Data, Memory, State diskMap } `json:"artifacts"`
	}
	if json.Unmarshal(raw, &maps) != nil {
		return Manifest{}, ErrInvalid
	}
	if maps.Protection.Mode != "" && maps.Protection.Mode != expected.Protection.Mode {
		return Manifest{}, ErrProtectionUnsupported
	}
	a, b, c := maps.Artifacts, e.Local.Artifacts, &expected.Artifacts
	for _, p := range []struct {
		raw diskMap
		pin checkpoint.Artifact
		dst *snapshotexport.Disk
	}{
		{a.Root, b.Root, &c.Root}, {a.Data, b.Data, &c.Data}, {a.Memory, b.Memory, &c.Memory}, {a.State, b.State, &c.State},
	} {
		count := (p.pin.Bytes-1)/snapshotexport.ChunkBytes + 1
		dec := json.NewDecoder(bytes.NewReader(p.raw.Extents))
		if token, err := dec.Token(); err != nil || token != json.Delim('[') {
			return Manifest{}, ErrInvalid
		}
		p.dst.Bytes, p.dst.SHA256 = p.pin.Bytes, p.pin.SHA256
		for dec.More() {
			if int64(len(p.dst.Extents)) >= count {
				return Manifest{}, ErrInvalid
			}
			var extent snapshotexport.Extent
			if dec.Decode(&extent) != nil {
				return Manifest{}, ErrInvalid
			}
			p.dst.Extents = append(p.dst.Extents, extent)
		}
		if int64(len(p.dst.Extents)) != count {
			return Manifest{}, ErrInvalid
		}
	}
	if _, err = expected.pairs(e); err != nil {
		return Manifest{}, err
	}
	canonical, err := json.Marshal(expected)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Manifest{}, ErrInvalid
	}
	return expected, nil
}
