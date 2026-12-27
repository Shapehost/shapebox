// Package executiongrant signs short-lived start capabilities with a dedicated
// Ed25519 key. A grant authorizes one bounded attempt, never receipt replay or
// runtime adoption; root-owned runtime journals enforce one-shot execution.
package executiongrant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

const Scope = "linux_machine_start"
const StopScope = "linux_machine_stop"
const DeleteScope = "linux_machine_delete"
const ExecScope = "linux_guest_exec"
const FileScope = "linux_guest_file"
const PTYScope = "linux_guest_pty"
const PTYDiscoveryScope = "linux_guest_pty_discovery"
const MaxLifetime = 90 * time.Second
const domain = "agents-cloud/execution-grant/v1\x00"

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var nodePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
var ErrInvalid = errors.New("invalid execution grant")

type Payload struct {
	DamageChallenge      string    `json:"damage_challenge,omitempty"`
	PreviewRouteID       string    `json:"preview_route_id,omitempty"`
	PreviewAttachmentID  string    `json:"preview_attachment_id,omitempty"`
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
type Grant struct {
	Payload   Payload `json:"payload"`
	Signature string  `json:"signature"`
}
type Signer struct{ key ed25519.PrivateKey }

func GenerateKey() ([]byte, error) {
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
func NewSigner(data []byte) (*Signer, error) {
	if len(data) > 16384 {
		return nil, ErrInvalid
	}
	// pem.Decode can skip a truncated key and return a later one.
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, ErrInvalid
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalid
	}
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, ErrInvalid
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	return &Signer{append(ed25519.PrivateKey(nil), key...)}, nil
}
func LoadSigner(path string) (*Signer, error) {
	data, e := config.ReadSecret(path)
	if e != nil {
		return nil, e
	}
	return NewSigner(data)
}
func (s *Signer) PublicKey() string {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey))
}

// KeyIDFor returns the key_id that grants signed by publicKey carry, or "" if
// publicKey is not a canonical unpadded base64url Ed25519 public key. It lets
// a verifier holding several trusted keys pick the one a grant names; the
// signature is still verified separately.
func KeyIDFor(publicKey string) string {
	public, e := base64.RawURLEncoding.DecodeString(publicKey)
	if e != nil || len(public) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(public) != publicKey {
		return ""
	}
	return keyID(public)
}

// KeyID returns the lowercase hex SHA-256 of the raw public key: the key_id that
// every grant signed by this key carries.
func (s *Signer) KeyID() string {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return ""
	}
	return keyID(s.key.Public().(ed25519.PublicKey))
}
func keyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}
func signingBytes(p Payload) []byte { raw, _ := json.Marshal(p); return append([]byte(domain), raw...) }
func validPayload(p Payload) bool {
	if p.DamageChallenge != "" && (p.Scope != CheckpointDamageRecoveryScope || !ValidDamageChallenge(p.DamageChallenge)) {
		return false
	}
	scoped := false
	switch p.Scope {
	case PreviewDiscoveryScope:
		scoped = hex32.MatchString(p.PreviewRouteID) && p.PreviewAttachmentID == "" && previewOnly(p)
	case PreviewOpenScope, PreviewRenewScope:
		scoped = hex32.MatchString(p.PreviewRouteID) && hex32.MatchString(p.PreviewAttachmentID) && previewOnly(p)

	case FileStreamWarmReleaseScope, FileStreamWarmLookupScope, FileStreamDiscoveryScope, FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamReadScope, FileStreamLookupScope, FileStreamReleaseScope:
		scoped = hex32.MatchString(p.FileTransferID) && desktopOnly(p) && p.DesktopSessionID == "" && p.DesktopAttachmentID == ""
	case DesktopDiscoveryScope:
		scoped = hex32.MatchString(p.DesktopSessionID) && p.DesktopAttachmentID == "" && desktopOnly(p)
	case DesktopOpenScope, DesktopRenewScope:
		scoped = hex32.MatchString(p.DesktopSessionID) && hex32.MatchString(p.DesktopAttachmentID) && desktopOnly(p)

	case RebootPreparationScope, RebootPreparedRetirementScope, RebootRetirementScope, RebootCollectionScope, OrdinaryResumeCleanupPrepareScope, OrdinaryResumeCleanupScope, OrdinaryResumeDisposalPrepareScope, OrdinaryResumeDisposalScope, OrdinaryResumeRecoveryRepairPrepareScope, OrdinaryResumeRecoveryRepairScope, OrdinaryResumeRecoveryPrepareScope, OrdinaryResumeRecoveryScope, CheckpointTransitionCleanupScope, CheckpointTransitionOwnershipObservationScope, CheckpointTransitionPredecessorDisposalPrepareScope, CheckpointTransitionPredecessorDisposalScope, CheckpointTransitionCollectScope, CheckpointTransitionAmbiguousDisposalPrepareScope, CheckpointTransitionAmbiguousDisposalScope, CheckpointTransitionAmbiguousPrepareScope, CheckpointTransitionAmbiguousScope, CheckpointTransitionDisposalPrepareScope, CheckpointTransitionDisposalScope, CheckpointTransitionTerminalPrepareScope, CheckpointTransitionTerminalScope, QualificationProvenanceAcceptScope, CheckpointTransitionResumeScope, CheckpointTransitionPrepareScope, CheckpointResumeDisposalScope, CheckpointResumeDisposalPrepareScope, CheckpointCollectScope, CheckpointDiscoveryScope, CheckpointSuspendScope, CheckpointResumeScope, CheckpointCleanupScope, CheckpointRecoveryProbeScope, CheckpointResumeRefusalProbeScope, CheckpointSuspendRecoveryProbeScope, CheckpointDamageProbeScope, CheckpointDamageFenceScope, CheckpointDamageEvidenceScope, CheckpointCleanupInspectionScope, CheckpointDamageRecoveryScope, CheckpointSuspendAbortScope, CheckpointSuspendResidueDisposalScope, CheckpointAbortScope, CheckpointResumeRetirementScope, CheckpointResumeRetirementPrepareScope, CheckpointColdRecoveryScope, CheckpointColdDisposalScope, CheckpointColdLaunchRecoveryScope, CheckpointColdContainedRecoveryScope, PublicationRestoreAbortScope, PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope, Scope, SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope:
		scoped = p.PTYSessionID == "" && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
	case StopScope:
		scoped = p.PTYSessionID == "" && hex32.MatchString(p.StopOperationID) && p.FileOperationID == "" && p.ExecOperationID == "" && p.DeleteOperationID == ""
	case DeleteScope:
		scoped = p.PTYSessionID == "" && hex32.MatchString(p.DeleteOperationID) && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == ""
	case ExecScope, ExecRetirementScope, ExecJobStartScope, ExecJobObserveScope, ExecJobCancelScope:
		scoped = p.PTYSessionID == "" && hex32.MatchString(p.ExecOperationID) && p.FileOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
	case FileScope:
		scoped = p.PTYSessionID == "" && hex32.MatchString(p.FileOperationID) && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
	case PTYScope:
		scoped = hex32.MatchString(p.PTYSessionID) && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
	case PTYDiscoveryScope:
		scoped = p.PTYSessionID == "" && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
	}
	if p.Scope != DesktopDiscoveryScope && p.Scope != DesktopOpenScope && p.Scope != DesktopRenewScope && (p.DesktopSessionID != "" || p.DesktopAttachmentID != "") {
		scoped = false
	}
	if (p.Scope == DesktopDiscoveryScope || p.Scope == DesktopOpenScope || p.Scope == DesktopRenewScope) && p.ExpiresAt.Sub(p.IssuedAt) > DesktopMaxLifetime {
		scoped = false
	}
	if !fileStreamScope(p.Scope) && !warmFileStreamScope(p.Scope) && p.Scope != FileStreamDiscoveryScope && p.FileTransferID != "" {
		scoped = false
	}
	if (fileStreamScope(p.Scope) || warmFileStreamScope(p.Scope) || p.Scope == FileStreamDiscoveryScope) && p.ExpiresAt.Sub(p.IssuedAt) > FileStreamMaxLifetime {
		scoped = false
	}
	if p.Scope != PreviewDiscoveryScope && p.Scope != PreviewOpenScope && p.Scope != PreviewRenewScope {
		if p.PreviewRouteID != "" || p.PreviewAttachmentID != "" {
			scoped = false
		}
	} else if p.ExpiresAt.Sub(p.IssuedAt) > PreviewMaxLifetime {
		scoped = false
	}
	if checkpointScope(p.Scope) && p.ExpiresAt.Sub(p.IssuedAt) > checkpointLifetime(p.Scope) {
		scoped = false
	}
	maximum := MaxLifetime
	if p.Scope == OrdinaryResumeCleanupPrepareScope || p.Scope == OrdinaryResumeDisposalPrepareScope || p.Scope == OrdinaryResumeRecoveryRepairPrepareScope || p.Scope == OrdinaryResumeRecoveryPrepareScope || p.Scope == CheckpointTransitionPredecessorDisposalPrepareScope || p.Scope == CheckpointTransitionAmbiguousDisposalPrepareScope || p.Scope == CheckpointTransitionAmbiguousPrepareScope || p.Scope == CheckpointTransitionDisposalPrepareScope || p.Scope == CheckpointTransitionTerminalPrepareScope || p.Scope == CheckpointTransitionPrepareScope || p.Scope == CheckpointResumeRetirementPrepareScope || p.Scope == CheckpointResumeDisposalPrepareScope || p.Scope == RebootCollectionScope {
		maximum = checkpointLifetime(p.Scope)
	} else if p.Scope == RebootPreparationScope {
		maximum = RebootPreparationMaxLifetime
	}
	return p.Version == 1 && scoped && hex64.MatchString(p.KeyID) && hex64.MatchString(p.CommandSHA256) && nodePattern.MatchString(p.NodeID) && hex64.MatchString(p.NodeGenerationSHA256) && hex32.MatchString(p.OperationID) && !p.IssuedAt.IsZero() && p.ExpiresAt.After(p.IssuedAt) && p.ExpiresAt.Sub(p.IssuedAt) <= maximum
}
func (s *Signer) Sign(commandHash, node, nodeGeneration, operation string, now time.Time) (Grant, error) {
	var empty Grant
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return empty, ErrInvalid
	}
	now = now.UTC()
	p := Payload{Version: 1, Scope: Scope, KeyID: keyID(s.key.Public().(ed25519.PublicKey)), CommandSHA256: commandHash, NodeID: node, NodeGenerationSHA256: nodeGeneration, OperationID: operation, IssuedAt: now, ExpiresAt: now.Add(MaxLifetime)}
	if !validPayload(p) {
		return empty, ErrInvalid
	}
	return Grant{Payload: p, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(p)))}, nil
}
func Verify(publicKey string, g Grant, now time.Time) error {
	public, e := base64.RawURLEncoding.DecodeString(publicKey)
	if e != nil || len(public) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(public) != publicKey {
		return ErrInvalid
	}
	signature, e := base64.RawURLEncoding.DecodeString(g.Signature)
	if e != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != g.Signature {
		return ErrInvalid
	}
	p := g.Payload
	if !validPayload(p) || p.KeyID != keyID(public) || now.IsZero() || p.IssuedAt.After(now.Add(5*time.Second)) || !now.Before(p.ExpiresAt) {
		return ErrInvalid
	}
	if !ed25519.Verify(public, signingBytes(p), signature) {
		return ErrInvalid
	}
	return nil
}
func VerifyFor(publicKey string, g Grant, commandHash, node, nodeGeneration, operation string, now time.Time) error {
	if e := Verify(publicKey, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != Scope || p.CommandSHA256 != commandHash || p.NodeID != node || p.NodeGenerationSHA256 != nodeGeneration || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

func (s *Signer) SignDelete(hash, node, generation, operation, deletion string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = DeleteScope
	g.Payload.DeleteOperationID = deletion
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyDeleteFor(public string, g Grant, hash, node, generation, operation, deletion string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != DeleteScope || p.DeleteOperationID != deletion || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

func (s *Signer) SignStop(hash, node, generation, operation, deletion string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = StopScope
	g.Payload.StopOperationID = deletion
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyStopFor(public string, g Grant, hash, node, generation, operation, deletion string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != StopScope || p.StopOperationID != deletion || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

func (s *Signer) SignExec(hash, node, generation, operation, execID string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = ExecScope
	g.Payload.ExecOperationID = execID
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyExecFor(public string, g Grant, hash, node, generation, operation, execID string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != ExecScope || p.ExecOperationID != execID || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

func (s *Signer) SignFile(hash, node, generation, operation, fileID string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = FileScope
	g.Payload.FileOperationID = fileID
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyFileFor(public string, g Grant, hash, node, generation, operation, fileID string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != FileScope || p.FileOperationID != fileID || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

// SignPTY binds one canonical session request, including operation, writer lease,
// sequence and input hash through its command digest. It is not blanket session authority.
func (s *Signer) SignPTY(hash, node, generation, operation, session string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = PTYScope
	g.Payload.PTYSessionID = session
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyPTYFor(public string, g Grant, hash, node, generation, operation, session string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != PTYScope || p.PTYSessionID != session || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

// Discovery grants bind a canonical runtime identity without a session or epoch.
// They cannot authorize open, read, input, resize or close requests.
func (s *Signer) SignPTYDiscovery(hash, node, generation, operation string, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, operation, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = PTYDiscoveryScope
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyPTYDiscoveryFor(public string, g Grant, hash, node, generation, operation string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != PTYDiscoveryScope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}
