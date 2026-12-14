package checkpointpublication

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestImportStream(t *testing.T) {
	e, b, obs, dcm, local := importFixture(t)
	at := e.Local.CreatedAt.Add(time.Minute)
	stale := obs
	stale.ClaimOperationID = strings.Repeat("7", 32)
	for _, bad := range []struct {
		dcm, local []byte
		obs        ImportObservation
	}{
		{nil, local, obs}, {dcm, append(bytes.Clone(local), ' '), obs}, {dcm, local, stale},
	} {
		if s, err := beginImportStream(e, b, bad.dcm, bad.local, bad.obs); err == nil || s != nil {
			t.Fatal("began invalid import")
		}
	}
	s, err := beginImportStream(e, b, dcm, local, obs)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := s.seal(b, obs, at); raw != nil || err == nil {
		t.Fatal("empty seal")
	}
	root := s.disks[0].Extents[0]
	body := []byte("root")
	wrong := b
	wrong.AttemptID = strings.Repeat("9", 32)
	if s.write(wrong, 0, root, body) == nil || s.write(b, -1, root, body) == nil || s.write(b, math.MaxInt, root, body) == nil ||
		s.write(b, 0, root, body[:3]) == nil || s.write(b, 0, s.disks[1].Extents[0], []byte("data")) == nil {
		t.Fatal("wrong attempt, index, length or order")
	}
	for _, edit := range []func(*snapshotexport.Extent){
		func(x *snapshotexport.Extent) { x.Role = "../root" },
		func(x *snapshotexport.Extent) { x.Offset = math.MaxInt64 },
		func(x *snapshotexport.Extent) { x.Length = snapshotexport.ChunkBytes + 1 },
		func(x *snapshotexport.Extent) { x.SHA256 = classFixtureHash("wrong") },
		func(x *snapshotexport.Extent) { x.Encoding = "zero" },
	} {
		x := root
		edit(&x)
		if s.write(b, 0, x, body) == nil {
			t.Fatal("changed extent accepted", x)
		}
	}
	_, files := publicationFixture()
	buf := make([]byte, snapshotexport.ChunkBytes+1)
	for role, file := range []io.ReaderAt{files.Root, files.Data, files.Memory, files.State} {
		for index, x := range s.disks[role].Extents {
			chunk := buf[:x.Length]
			if n, err := file.ReadAt(chunk, x.Offset); err != nil || n != len(chunk) {
				t.Fatal(n, err)
			}
			if role == 2 && index == 0 {
				if s.write(b, index, x, buf) == nil || s.write(b, 2, s.disks[role].Extents[2], make([]byte, snapshotexport.ChunkBytes)) == nil {
					t.Fatal("oversize or skipped memory chunk")
				}
			}
			if raw, err := s.seal(b, obs, at); raw != nil || err == nil {
				t.Fatal("partial seal")
			}
			if err := s.write(b, index, x, chunk); err != nil {
				t.Fatal(x, err)
			}
			// Reproduce a lost acknowledgement. The retry must not advance twice.
			if err := s.write(b, index, x, chunk); err != nil {
				t.Fatal("replay", err)
			}
			chunk[0] ^= 1
			if s.write(b, index, x, chunk) == nil {
				t.Fatal("changed replay accepted", x)
			}
		}
	}
	stale = obs
	stale.ObservedClass.KVMPlatformSHA256 = classFixtureHash("platform drift")
	if raw, err := s.seal(b, stale, at); raw != nil || err != ErrClassMismatch {
		t.Fatal("seal after drift", err)
	}
	stale = obs
	stale.HostBootID = e.Local.Compatibility.HostBootID
	if raw, err := s.seal(b, stale, at); raw != nil || err != ErrImportIdentity {
		t.Fatal("reboot at seal", err)
	}
	if raw, err := s.seal(wrong, obs, at); raw != nil || err == nil {
		t.Fatal("wrong attempt at seal")
	}
	raw, err := s.seal(b, obs, at)
	if err != nil {
		t.Fatal(err)
	}
	o := checkpoint.Ownership{Version: importFixtureOwnershipVersion, Revision: 1, Phase: "imported", ManifestSHA256: b.LocalManifestSHA256, CheckpointID: b.CheckpointID}
	if err = CheckImportedIdentity(e, b, dcm, local, raw, obs, o); err != nil {
		t.Fatal(err)
	}
	first := bytes.Clone(raw)
	raw[0] ^= 1
	again, err := s.seal(b, obs, at.Add(time.Minute))
	if err != nil || !bytes.Equal(again, first) || s.write(b, 0, root, body) == nil {
		t.Fatal("seal replay or late write", err)
	}
}

func TestImportStreamFullDigest(t *testing.T) {
	e, b, obs, dcm, local := importFixture(t)
	m, err := DecodeManifest(dcm, b.DurableManifestSHA256, e)
	if err != nil {
		t.Fatal(err)
	}
	// Fabricate a canonical DCM whose extent agrees with the transmitted
	// bytes, but whose reconstructed role disagrees with the source pin.
	bad := []byte("toor")
	m.Artifacts.Root.Extents[0].SHA256 = sumBytes(bad)
	dcm, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	b.DurableManifestSHA256 = sumBytes(dcm)
	s, err := beginImportStream(e, b, dcm, local, obs)
	if err != nil {
		t.Fatal(err)
	}
	x := m.Artifacts.Root.Extents[0]
	if s.write(b, 0, x, bad) != ErrInvalid || s.write(b, 0, x, bad) == nil {
		t.Fatal("accepted role digest mismatch or retry")
	}
	if raw, err := s.seal(b, obs, e.Local.CreatedAt); err == nil || raw != nil {
		t.Fatal("sealed failed stream")
	}
}
