package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func streamFixture() (guestfilestream.Command, guestfilestream.Descriptor, time.Time) {
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	c := guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash, NodeID: "node-a", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1, GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: id}, TransferID: id, Action: "put", Name: "file.bin", Size: 17, ContentSHA256: hash, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	h, _ := c.SHA256()
	return c, guestfilestream.Descriptor{Version: 2, TransferID: id, CommandSHA256: h, Size: 17, ContentSHA256: hash}, now
}
func TestFileStreamScopesAndDescriptorBinding(t *testing.T) {
	s := testSigner(t)
	c, d, now := streamFixture()
	scopes := []string{FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamReadScope, FileStreamLookupScope, FileStreamReleaseScope}
	for _, scope := range scopes {
		t.Run(scope, func(t *testing.T) {
			command := c
			var descriptor *guestfilestream.Descriptor
			if scope == FileStreamReadScope {
				command.Action = "get"
				command.Size = 0
				command.ContentSHA256 = ""
				command.MaxBytes = 100
				h, _ := command.SHA256()
				v := d
				v.CommandSHA256 = h
				descriptor = &v
			} else if scope == FileStreamWriteScope || scope == FileStreamCommitScope {
				v := d
				descriptor = &v
			}
			g, e := s.SignFileStream(scope, command, descriptor, now, now.Add(30*time.Second))
			if e != nil || VerifyFileStreamFor(s.PublicKey(), g, scope, command, descriptor, now) != nil {
				t.Fatal(e)
			}
			for _, other := range scopes {
				if other != scope && VerifyFileStreamFor(s.PublicKey(), g, other, command, descriptor, now) == nil {
					t.Fatal("cross-scope replay", other)
				}
			}
			if VerifyFor(s.PublicKey(), g, g.Payload.CommandSHA256, command.NodeID, command.NodeGenerationSHA256, command.StartOperationID, now) == nil {
				t.Fatal("stream became start")
			}
			for _, mutate := range []func(*guestfilestream.Command){func(v *guestfilestream.Command) { v.ProjectID = strings.Repeat("c", 32) }, func(v *guestfilestream.Command) { v.MachineGeneration++ }, func(v *guestfilestream.Command) { v.GuestBootID = "22222222-2222-2222-2222-222222222222" }, func(v *guestfilestream.Command) { v.AgentEpoch = strings.Repeat("d", 32) }, func(v *guestfilestream.Command) { v.NodeGenerationSHA256 = strings.Repeat("c", 64) }} {
				v := command
				mutate(&v)
				if VerifyFileStreamFor(s.PublicKey(), g, scope, v, descriptor, now) == nil {
					t.Fatal("changed identity accepted")
				}
			}
			if descriptor != nil {
				v := *descriptor
				v.ContentSHA256 = strings.Repeat("d", 64)
				if VerifyFileStreamFor(s.PublicKey(), g, scope, command, &v, now) == nil {
					t.Fatal("changed descriptor accepted")
				}
				if _, e = s.SignFileStream(scope, command, nil, now, now.Add(time.Second)); e == nil {
					t.Fatal("missing descriptor")
				}
			}
			if VerifyFileStreamFor(s.PublicKey(), g, scope, command, descriptor, g.Payload.ExpiresAt) == nil {
				t.Fatal("expiry equality accepted")
			}
		})
	}
	if _, e := s.SignFileStream(FileStreamPrepareScope, c, &d, now, now.Add(time.Second)); e == nil {
		t.Fatal("prepare descriptor accepted")
	}
}
func TestFileStreamLifetimeAndHistoricalCleanup(t *testing.T) {
	s := testSigner(t)
	c, d, now := streamFixture()
	for _, until := range []time.Time{now, now.Add(-time.Second), now.Add(31 * time.Second)} {
		if _, e := s.SignFileStream(FileStreamWriteScope, c, &d, now, until); e == nil {
			t.Fatal("invalid lifetime")
		}
	}
	late := c.ExpiresAt
	for _, scope := range []string{FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope} {
		var descriptor *guestfilestream.Descriptor
		if scope != FileStreamPrepareScope {
			descriptor = &d
		}
		if _, e := s.SignFileStream(scope, c, descriptor, late, late.Add(time.Second)); e == nil {
			t.Fatal("expired work")
		}
	}
	if _, e := s.SignFileStream(FileStreamWriteScope, c, &d, c.ExpiresAt.Add(-time.Second), c.ExpiresAt.Add(time.Second)); e == nil {
		t.Fatal("outliving command")
	}
	for _, scope := range []string{FileStreamLookupScope, FileStreamReleaseScope} {
		g, e := s.SignFileStream(scope, c, nil, late, late.Add(time.Second))
		if e != nil || VerifyFileStreamFor(s.PublicKey(), g, scope, c, nil, late) != nil {
			t.Fatal("historical cleanup denied", e)
		}
	}
}
func TestFileStreamRejectsAllLegacyPurposeFields(t *testing.T) {
	s := testSigner(t)
	c, _, now := streamFixture()
	g, e := s.SignFileStream(FileStreamPrepareScope, c, nil, now, now.Add(time.Second))
	if e != nil {
		t.Fatal(e)
	}
	resign := func(g Grant) Grant {
		g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
		return g
	}
	for _, mutate := range []func(*Payload){func(p *Payload) { p.FileOperationID = c.TransferID }, func(p *Payload) { p.ExecOperationID = c.TransferID }, func(p *Payload) { p.StopOperationID = c.TransferID }, func(p *Payload) { p.DeleteOperationID = c.TransferID }, func(p *Payload) { p.PTYSessionID = c.TransferID }, func(p *Payload) { p.DesktopSessionID = c.TransferID }, func(p *Payload) { p.DesktopAttachmentID = c.TransferID }} {
		v := g
		mutate(&v.Payload)
		if Verify(s.PublicKey(), resign(v), now) == nil {
			t.Fatal("mixed purpose accepted")
		}
	}
	old := []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope, DesktopDiscoveryScope, DesktopOpenScope, DesktopRenewScope, SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope, PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope, PublicationRestoreAbortScope}
	for _, scope := range old {
		v := g
		v.Payload.Scope = scope
		switch scope {
		case StopScope:
			v.Payload.StopOperationID = c.TransferID
		case DeleteScope:
			v.Payload.DeleteOperationID = c.TransferID
		case ExecScope:
			v.Payload.ExecOperationID = c.TransferID
		case FileScope:
			v.Payload.FileOperationID = c.TransferID
		case PTYScope:
			v.Payload.PTYSessionID = c.TransferID
		case DesktopDiscoveryScope:
			v.Payload.DesktopSessionID = c.TransferID
		case DesktopOpenScope, DesktopRenewScope:
			v.Payload.DesktopSessionID = c.TransferID
			v.Payload.DesktopAttachmentID = c.TransferID
		}
		if Verify(s.PublicKey(), resign(v), now) == nil {
			t.Fatal("legacy accepted transfer field", scope)
		}
		v.Payload.FileTransferID = ""
		if !validPayload(v.Payload) {
			t.Fatal("invalid legacy test fixture", scope)
		}
	}
	legacy, _ := s.Sign(c.ContentSHA256, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, now)
	raw, _ := json.Marshal(legacy)
	if strings.Contains(string(raw), "file_transfer_id") {
		t.Fatal("legacy wire changed")
	}
}
