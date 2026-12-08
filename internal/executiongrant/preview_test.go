package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"strings"
	"testing"
	"time"
)

func previewFixture(t *testing.T) (*Signer, guestpreview.Discovery, guestpreview.Open, time.Time) {
	t.Helper()
	pem, e := GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	s, e := NewSigner(pem)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	d := guestpreview.Discovery{Version: 1, Runtime: guestpreview.Runtime{ProjectID: strings.Repeat("1", 32), MachineID: strings.Repeat("2", 32), AssignmentID: strings.Repeat("3", 32), StartOperationID: strings.Repeat("4", 32), StartCommandSHA256: strings.Repeat("5", 64), NodeID: "node-1", NodeGenerationSHA256: strings.Repeat("6", 64), MachineGeneration: 1, AssignmentEpoch: 1}, Target: guestpreview.Target{Port: 8080, Protocol: guestpreview.ProtocolHTTP}, RouteID: strings.Repeat("7", 32), ChallengeID: strings.Repeat("8", 32)}
	q := guestpreview.Open{Version: 1, Identity: guestpreview.Identity{Runtime: d.Runtime, Target: d.Target, Epochs: guestpreview.Epochs{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: strings.Repeat("9", 32)}, RouteID: d.RouteID, AttachmentID: strings.Repeat("b", 32)}, ExpiresAt: now.Add(20 * time.Second)}
	return s, d, q, now
}
func TestPreviewGrantDomainAndIdentity(t *testing.T) {
	s, d, q, now := previewFixture(t)
	discovery, e := s.SignPreviewDiscovery(d, now)
	if e != nil || VerifyPreviewDiscovery(s.PublicKey(), discovery, d, now) != nil {
		t.Fatal(e)
	}
	changed := d
	changed.ChallengeID = strings.Repeat("0", 32)
	if VerifyPreviewDiscovery(s.PublicKey(), discovery, changed, now) == nil {
		t.Fatal("changed challenge accepted")
	}
	g, e := s.SignPreviewOpen(q, now)
	if e != nil || VerifyPreviewOpen(s.PublicKey(), g, q, now) != nil {
		t.Fatal(e)
	}
	renew := guestpreview.Renew{Version: q.Version, Identity: q.Identity, ExpiresAt: q.ExpiresAt}
	if VerifyPreviewRenew(s.PublicKey(), g, renew, now) == nil || VerifyPreviewDiscovery(s.PublicKey(), g, d, now) == nil {
		t.Fatal("cross-purpose grant accepted")
	}
	rg, e := s.SignPreviewRenew(renew, now)
	if e != nil || VerifyPreviewRenew(s.PublicKey(), rg, renew, now) != nil {
		t.Fatal(e)
	}
	if VerifyPreviewOpen(s.PublicKey(), rg, q, now) == nil {
		t.Fatal("renew opens new attachment")
	}
	for name, mutate := range map[string]func(*guestpreview.Open){"port": func(v *guestpreview.Open) { v.Identity.Port++ }, "epoch": func(v *guestpreview.Open) { v.Identity.AgentEpoch = strings.Repeat("c", 32) }, "attachment": func(v *guestpreview.Open) { v.Identity.AttachmentID = strings.Repeat("d", 32) }, "generation": func(v *guestpreview.Open) { v.Identity.MachineGeneration++ }, "expiry": func(v *guestpreview.Open) { v.ExpiresAt = v.ExpiresAt.Add(time.Second) }} {
		t.Run(name, func(t *testing.T) {
			v := q
			mutate(&v)
			if VerifyPreviewOpen(s.PublicKey(), g, v, now) == nil {
				t.Fatal("unbound preview identity")
			}
		})
	}
	if VerifyPreviewOpen(s.PublicKey(), g, q, q.ExpiresAt) == nil {
		t.Fatal("expired grant accepted")
	}
	q.ExpiresAt = now.Add(31 * time.Second)
	if _, e = s.SignPreviewOpen(q, now); e == nil {
		t.Fatal("overlong lease signed")
	}
}
func TestPreviewFieldsCannotSmuggleIntoLegacyGrants(t *testing.T) {
	s, d, _, now := previewFixture(t)
	legacy, e := s.Sign(d.StartCommandSHA256, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, now)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(legacy.Payload)
	if strings.Contains(string(raw), "preview_") {
		t.Fatal("legacy bytes changed")
	}
	bad := legacy
	bad.Payload.PreviewRouteID = d.RouteID
	bad.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(bad.Payload)))
	if Verify(s.PublicKey(), bad, now) == nil {
		t.Fatal("legacy scope accepted preview fields")
	}
	g, e := s.SignPreviewDiscovery(d, now)
	if e != nil {
		t.Fatal(e)
	}
	g.Payload.ExpiresAt = now.Add(31 * time.Second)
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	if Verify(s.PublicKey(), g, now) == nil {
		t.Fatal("signed overlong preview grant accepted")
	}
}

func TestPreviewDiscoveryDeadlineCap(t *testing.T) {
	s, d, _, now := previewFixture(t)
	until := now.Add(3 * time.Second)
	g, e := s.SignPreviewDiscoveryUntil(d, now, until)
	if e != nil || !g.Payload.ExpiresAt.Equal(until) || VerifyPreviewDiscovery(s.PublicKey(), g, d, now) != nil {
		t.Fatal("deadline cap", e)
	}
	if VerifyPreviewDiscovery(s.PublicKey(), g, d, until) == nil {
		t.Fatal("expired principal-bound grant")
	}
	for _, expiry := range []time.Time{now, now.Add(-time.Second), now.Add(PreviewMaxLifetime + time.Nanosecond)} {
		if _, e := s.SignPreviewDiscoveryUntil(d, now, expiry); e == nil {
			t.Fatal("invalid discovery deadline signed")
		}
	}
}

func TestPreviewPurposeIsolationAllScopes(t *testing.T) {
	s, d, q, now := previewFixture(t)
	base, e := s.Sign(d.StartCommandSHA256, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, now)
	if e != nil {
		t.Fatal(e)
	}
	scopes := []string{Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope, SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope, PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope, PublicationRestoreAbortScope, DesktopDiscoveryScope, DesktopOpenScope, DesktopRenewScope, FileStreamDiscoveryScope, FileStreamPrepareScope, FileStreamWriteScope, FileStreamReadScope, FileStreamCommitScope, FileStreamLookupScope, FileStreamReleaseScope}
	for _, scope := range scopes {
		t.Run(scope, func(t *testing.T) {
			p := base.Payload
			p.Scope = scope
			p.ExpiresAt = now.Add(20 * time.Second)
			switch scope {
			case StopScope:
				p.StopOperationID = d.RouteID
			case DeleteScope:
				p.DeleteOperationID = d.RouteID
			case ExecScope:
				p.ExecOperationID = d.RouteID
			case FileScope:
				p.FileOperationID = d.RouteID
			case PTYScope:
				p.PTYSessionID = d.RouteID
			case DesktopDiscoveryScope:
				p.DesktopSessionID = d.RouteID
			case DesktopOpenScope, DesktopRenewScope:
				p.DesktopSessionID = d.RouteID
				p.DesktopAttachmentID = q.Identity.AttachmentID
			case FileStreamDiscoveryScope, FileStreamPrepareScope, FileStreamWriteScope, FileStreamReadScope, FileStreamCommitScope, FileStreamLookupScope, FileStreamReleaseScope:
				p.FileTransferID = d.RouteID
			}
			if !validPayload(p) {
				t.Fatal("invalid baseline")
			}
			p.PreviewRouteID = d.RouteID
			if validPayload(p) {
				t.Fatal("legacy scope accepted preview field")
			}
			p.PreviewRouteID = ""
			p.PreviewAttachmentID = q.Identity.AttachmentID
			if validPayload(p) {
				t.Fatal("legacy scope accepted attachment")
			}
		})
	}
	g, e := s.SignPreviewOpen(q, now)
	if e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Payload){func(p *Payload) { p.PTYSessionID = d.RouteID }, func(p *Payload) { p.DesktopSessionID = d.RouteID }, func(p *Payload) { p.FileTransferID = d.RouteID }, func(p *Payload) { p.ExecOperationID = d.RouteID }, func(p *Payload) { p.FileOperationID = d.RouteID }, func(p *Payload) { p.StopOperationID = d.RouteID }, func(p *Payload) { p.DeleteOperationID = d.RouteID }} {
		p := g.Payload
		mutate(&p)
		if validPayload(p) {
			t.Fatal("preview accepted another purpose")
		}
	}
	// Compare against the exact pre-preview field layout rather than merely checking omission.
	type legacyPayload struct {
		FileTransferID       string    `json:"file_transfer_id,omitempty"`
		DesktopSessionID     string    `json:"desktop_session_id,omitempty"`
		DesktopAttachmentID  string    `json:"desktop_attachment_id,omitempty"`
		PTYSessionID         string    `json:"pty_session_id,omitempty"`
		FileOperationID      string    `json:"file_operation_id,omitempty"`
		ExecOperationID      string    `json:"exec_operation_id,omitempty"`
		StopOperationID      string    `json:"stop_operation_id,omitempty"`
		DeleteOperationID    string    `json:"delete_operation_id,omitempty"`
		Version              int       `json:"version"`
		Scope                string    `json:"scope"`
		KeyID                string    `json:"key_id"`
		CommandSHA256        string    `json:"command_sha256"`
		NodeID               string    `json:"node_id"`
		NodeGenerationSHA256 string    `json:"node_generation_sha256"`
		OperationID          string    `json:"operation_id"`
		IssuedAt             time.Time `json:"issued_at"`
		ExpiresAt            time.Time `json:"expires_at"`
	}
	raw, _ := json.Marshal(base.Payload)
	var old legacyPayload
	if json.Unmarshal(raw, &old) != nil {
		t.Fatal("legacy decode")
	}
	expected, _ := json.Marshal(old)
	if string(raw) != string(expected) {
		t.Fatalf("legacy serialization changed")
	}
}
