package checkpoint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func rewriteSnapshotJSON(t *testing.T, raw []byte, out any, change func()) []byte {
	t.Helper()
	if e := json.Unmarshal(raw, out); e != nil {
		t.Fatal(e)
	}
	change()
	b, e := json.Marshal(out)
	if e != nil {
		t.Fatal(e)
	}
	return append(b, '\n')
}

func flipDigest(d string) string {
	if d[0] == '0' {
		return "1" + d[1:]
	}
	return "0" + d[1:]
}

func TestDiskRecoverySnapshotBindsProvenance(t *testing.T) {
	s, root, m, ev := integrityFixture(t, MemoryFileName)
	defer s.Close()
	raw, e := os.ReadFile(filepath.Join(root, m.CheckpointID+".provenance.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateDiskRecoverySnapshot(raw, m, ev); e != nil {
		t.Fatal("exact evidence refused", e)
	}
	for bad, change := range map[string]func(*[]byte, *Manifest, *DiskRecoveryEvidence){
		"provenance_hash":   func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.ProvenanceSHA256 = flipDigest(e.ProvenanceSHA256) },
		"memory_inode":      func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.Inode++ },
		"memory_device":     func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.Device++ },
		"state_inode":       func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.State.Inode++ },
		"state_bytes":       func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.State.Bytes++ },
		"no_damage":         func(_ *[]byte, _ *Manifest, e *DiskRecoveryEvidence) { e.Memory.ObservedSHA256 = e.Memory.ExpectedSHA256 },
		"foreign_manifest":  func(_ *[]byte, m *Manifest, _ *DiskRecoveryEvidence) { m.CreatedAt = m.CreatedAt.Add(time.Second) },
		"noncanonical":      func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) { *p = append(*p, '\n') },
		"missing":           func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) { *p = nil },
		"changed_directory": func(p *[]byte, _ *Manifest, _ *DiskRecoveryEvidence) {
			var pp publicationProvenance
			*p = rewriteSnapshotJSON(t, *p, &pp, func() { pp.Directory.Inode++ })
		},
	} {
		t.Run(bad, func(t *testing.T) {
			p, mm, e := append([]byte(nil), raw...), m, ev
			change(&p, &mm, &e)
			if ValidateDiskRecoverySnapshot(p, mm, e) == nil {
				t.Fatal("accepted")
			}
		})
	}
}
