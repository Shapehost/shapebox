package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"
)

const OrdinaryResumeRecoveryRepairPrepareScope = "linux_ordinary_resume_recovery_repair_prepare"
const OrdinaryResumeRecoveryRepairScope = "linux_ordinary_resume_recovery_repair"
const OrdinaryResumeCleanupPrepareScope = "linux_ordinary_resume_cleanup_prepare"
const OrdinaryResumeCleanupScope = "linux_ordinary_resume_cleanup"
const OrdinaryResumeCleanupPrepareMaxLifetime = 5 * time.Minute

const OrdinaryResumeDisposalPrepareScope = "linux_ordinary_resume_disposal_prepare"
const OrdinaryResumeDisposalScope = "linux_ordinary_resume_disposal"
const OrdinaryResumeDisposalPrepareMaxLifetime = 5 * time.Minute

const OrdinaryResumeRecoveryPrepareScope = "linux_ordinary_resume_recovery_prepare"
const OrdinaryResumeRecoveryScope = "linux_ordinary_resume_recovery"
const OrdinaryResumeRecoveryPrepareMaxLifetime = 5 * time.Minute

const CheckpointTransitionAmbiguousPrepareScope = "linux_checkpoint_transition_ambiguous_prepare"
const CheckpointTransitionAmbiguousScope = "linux_checkpoint_transition_ambiguous"
const CheckpointTransitionAmbiguousDisposalPrepareScope = "linux_checkpoint_transition_ambiguous_disposal_prepare"
const CheckpointTransitionAmbiguousDisposalScope = "linux_checkpoint_transition_ambiguous_disposal"
const CheckpointTransitionDisposalPrepareScope = "linux_checkpoint_transition_disposal_prepare"
const CheckpointTransitionPredecessorDisposalPrepareScope = "linux_checkpoint_transition_predecessor_disposal_prepare"
const CheckpointTransitionPredecessorDisposalScope = "linux_checkpoint_transition_predecessor_disposal"
const CheckpointTransitionOwnershipObservationScope = "linux_checkpoint_transition_ownership_observation"
const CheckpointTransitionCleanupScope = "linux_checkpoint_transition_cleanup"
const CheckpointTransitionCollectScope = "linux_checkpoint_transition_collect"
const CheckpointTransitionDisposalScope = "linux_checkpoint_transition_disposal"
const CheckpointTransitionTerminalPrepareScope = "linux_checkpoint_transition_terminal_prepare"
const CheckpointTransitionTerminalScope = "linux_checkpoint_transition_terminal"
const CheckpointTransitionResumeScope = "linux_checkpoint_transition_resume"
const CheckpointTransitionPrepareScope = "linux_checkpoint_transition_prepare"
const QualificationProvenanceAcceptScope = "linux_qualification_provenance_accept"
const RebootRetirementScope = "linux_reboot_retirement"

// RebootCollectionScope authorizes typed storage collection of one reboot-
// retired machine. The longer window covers the full-hash inventory that must
// precede the durable intent; every later durable step rechecks the grant and a
// lapsed grant leaves a journaled state that only an exact repair continues.
const RebootCollectionScope = "linux_reboot_collection"
const RebootCollectionMaxLifetime = 2 * time.Minute

const CheckpointDiscoveryScope = "linux_checkpoint_discovery"
const CheckpointSuspendScope = "linux_checkpoint_suspend"
const CheckpointResumeScope = "linux_checkpoint_resume"
const CheckpointCollectScope = "linux_checkpoint_collect"
const CheckpointCleanupScope = "linux_checkpoint_cleanup"
const CheckpointRecoveryProbeScope = "linux_checkpoint_recovery_probe"
const CheckpointResumeRefusalProbeScope = "linux_checkpoint_resume_refusal_probe"

// CheckpointSuspendRecoveryProbeScope authorizes one read-only observation of
// a suspend that failed after its durable intent (CKP-105 follow-up, slice S2
// of docs/design/checkpoint-post-pause-recovery.md). It binds the probe
// challenge digest and the suspend operation, so a replayed suspend grant
// (same operation, other scope and digest) never authorizes it.
const CheckpointSuspendRecoveryProbeScope = "linux_checkpoint_suspend_recovery_probe"

// CheckpointDamageProbeScope authorizes one read-only damage diagnosis of a
// resume's checkpoint (CKP-10 slice S1, docs/design/checkpoint-damaged-recovery.md
// §2.1). It binds the probe challenge digest, the node, the resume's node
// generation and the resume operation, so a replayed resume or refusal
// probe grant (same operation, other scope and digest) never authorizes it.
const CheckpointDamageProbeScope = "linux_checkpoint_damage_probe"

// CheckpointDamageFenceScope authorizes one damage fence (CKP-10 slice S2,
// docs/design/checkpoint-damaged-recovery.md §2.2): the helper re-runs the
// accepted diagnosis under the lifecycle lock and durably fences the
// pre-claim resume. It binds the fence command digest, the node, the
// resume's node generation and the fence operation, so a probe, resume or
// abort grant never authorizes it.
const CheckpointDamageFenceScope = "linux_checkpoint_damage_fence"

// CheckpointSuspendAbortScope authorizes one abort of a suspend that failed
// after its durable intent back to running (CKP-105 follow-up, slice S3): the
// helper removes the suspend's RAM copies and resumes the paused source. It
// binds the abort command digest and the abort operation (a new operation,
// never the suspend's), and the helper also requires the current host
// generation to equal the suspend's, so a reboot or helper restart ends it.
const CheckpointSuspendAbortScope = "linux_checkpoint_suspend_abort"

// CheckpointSuspendResidueDisposalScope authorizes one R4 residue disposal of
// a suspend that failed after its durable intent and whose source owner is
// lost (CKP-105 follow-up, slice S5b): the helper removes the RAM copies at
// rest and writes the failed receipt; no guest is involved. The platform
// operator alone admits it (owner decision Q6). It binds the disposal command
// digest, the node, the suspend's node generation and the disposal operation
// (a new operation). Like the recovery probe its authority is historical at
// the helper: R4 is exactly the owner a helper restart or a reboot lost, so
// the helper consults no current generation.
const CheckpointSuspendResidueDisposalScope = "linux_checkpoint_suspend_residue_disposal"
const CheckpointAbortScope = "linux_checkpoint_abort"
const CheckpointResumeDisposalScope = "linux_checkpoint_resume_disposal"
const CheckpointResumeDisposalPrepareScope = "linux_checkpoint_resume_disposal_prepare"
const CheckpointResumeDisposalPrepareMaxLifetime = 10 * time.Minute
const CheckpointResumeRetirementScope = "linux_checkpoint_resume_retirement"
const CheckpointResumeRetirementPrepareScope = "linux_checkpoint_resume_retirement_prepare"
const CheckpointColdRecoveryScope = "linux_checkpoint_cold_recovery"
const CheckpointColdDisposalScope = "linux_checkpoint_cold_disposal"
const CheckpointColdLaunchRecoveryScope = "linux_checkpoint_cold_launch_recovery"
const CheckpointColdContainedRecoveryScope = "linux_checkpoint_cold_contained_recovery"
const CheckpointMaxLifetime = 30 * time.Second
const CheckpointResumeRetirementPrepareMaxLifetime = 10 * time.Minute

func checkpointLifetime(scope string) time.Duration {
	if scope == OrdinaryResumeCleanupPrepareScope {
		return OrdinaryResumeCleanupPrepareMaxLifetime
	}
	if scope == OrdinaryResumeDisposalPrepareScope {
		return OrdinaryResumeDisposalPrepareMaxLifetime
	}
	if scope == OrdinaryResumeRecoveryPrepareScope || scope == OrdinaryResumeRecoveryRepairPrepareScope {
		return OrdinaryResumeRecoveryPrepareMaxLifetime
	}
	if scope == CheckpointTransitionPredecessorDisposalPrepareScope || scope == CheckpointTransitionAmbiguousDisposalPrepareScope || scope == CheckpointTransitionAmbiguousPrepareScope || scope == CheckpointTransitionDisposalPrepareScope || scope == CheckpointTransitionTerminalPrepareScope || scope == CheckpointResumeDisposalPrepareScope || scope == CheckpointTransitionPrepareScope {
		return CheckpointResumeDisposalPrepareMaxLifetime
	}
	if scope == CheckpointResumeRetirementPrepareScope {
		return CheckpointResumeRetirementPrepareMaxLifetime
	}
	if scope == RebootCollectionScope {
		return RebootCollectionMaxLifetime
	}
	return CheckpointMaxLifetime
}

func checkpointScope(scope string) bool {
	return scope == RebootPreparedRetirementScope || scope == RebootRetirementScope || scope == RebootCollectionScope || scope == OrdinaryResumeCleanupPrepareScope || scope == OrdinaryResumeCleanupScope || scope == OrdinaryResumeDisposalPrepareScope || scope == OrdinaryResumeDisposalScope || scope == OrdinaryResumeRecoveryRepairPrepareScope || scope == OrdinaryResumeRecoveryRepairScope || scope == OrdinaryResumeRecoveryPrepareScope || scope == OrdinaryResumeRecoveryScope || scope == CheckpointTransitionCleanupScope || scope == CheckpointTransitionOwnershipObservationScope || scope == CheckpointTransitionPredecessorDisposalPrepareScope || scope == CheckpointTransitionPredecessorDisposalScope || scope == CheckpointTransitionCollectScope || scope == CheckpointTransitionAmbiguousDisposalScope || scope == CheckpointTransitionAmbiguousDisposalPrepareScope || scope == CheckpointTransitionAmbiguousPrepareScope || scope == CheckpointTransitionAmbiguousScope || scope == CheckpointTransitionDisposalPrepareScope || scope == CheckpointTransitionDisposalScope || scope == CheckpointTransitionTerminalPrepareScope || scope == CheckpointTransitionTerminalScope || scope == QualificationProvenanceAcceptScope || scope == CheckpointTransitionResumeScope || scope == CheckpointTransitionPrepareScope || scope == CheckpointResumeDisposalScope || scope == CheckpointResumeDisposalPrepareScope || scope == CheckpointCollectScope || scope == CheckpointDiscoveryScope || scope == CheckpointSuspendScope || scope == CheckpointResumeScope || scope == CheckpointCleanupScope || scope == CheckpointRecoveryProbeScope || scope == CheckpointResumeRefusalProbeScope || scope == CheckpointSuspendRecoveryProbeScope || scope == CheckpointDamageProbeScope || scope == CheckpointDamageFenceScope || scope == CheckpointDamageEvidenceScope || scope == CheckpointCleanupInspectionScope || scope == CheckpointDamageRecoveryScope || scope == CheckpointSuspendAbortScope || scope == CheckpointSuspendResidueDisposalScope || scope == CheckpointAbortScope || scope == CheckpointResumeRetirementScope || scope == CheckpointResumeRetirementPrepareScope || scope == CheckpointColdRecoveryScope || scope == CheckpointColdDisposalScope || scope == CheckpointColdLaunchRecoveryScope || scope == CheckpointColdContainedRecoveryScope
}

// SignCheckpoint binds the entire validated immutable command hash. Callers
// validate their DTO before signing; the primitive boundary avoids a dependency
// cycle with the privileged runtime, which also verifies these grants.
func (s *Signer) SignCheckpoint(scope, hash, node, generation, operation string, now, until time.Time) (Grant, error) {
	return s.signCheckpoint(scope, hash, node, generation, operation, "", now, until)
}

// ValidDamageChallenge binds the phase and a fresh helper nonce. The
// command digest and enrolled node remain separate signed fields.
func ValidDamageChallenge(value string) bool {
	phase, nonce, ok := strings.Cut(value, ":")
	return ok && (phase == "prepare" || phase == "boot") && hex32.MatchString(nonce)
}

func (s *Signer) SignDamageRecovery(hash, node, generation, operation, challenge string, now, until time.Time) (Grant, error) {
	if !ValidDamageChallenge(challenge) {
		return Grant{}, ErrInvalid
	}
	return s.signCheckpoint(CheckpointDamageRecoveryScope, hash, node, generation, operation, challenge, now, until)
}

func (s *Signer) signCheckpoint(scope, hash, node, generation, operation, challenge string, now, until time.Time) (Grant, error) {
	if !checkpointScope(scope) || now.IsZero() || !until.After(now) || until.Sub(now) > checkpointLifetime(scope) {
		return Grant{}, ErrInvalid
	}
	g, err := s.Sign(hash, node, generation, operation, now)
	if err != nil {
		return Grant{}, err
	}
	g.Payload.Scope = scope
	g.Payload.DamageChallenge = challenge
	g.Payload.ExpiresAt = until.UTC()
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}

func VerifyCheckpointFor(public string, g Grant, scope, hash, node, generation, operation string, now time.Time) error {
	if !checkpointScope(scope) || Verify(public, g, now) != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != scope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != operation {
		return ErrInvalid
	}
	return nil
}

// CheckpointDamageRecoveryScope is distinct from diagnosis, fencing and
// abort-based recovery. Only a command bound to the completed fence uses it.
const CheckpointDamageRecoveryScope = "linux_checkpoint_damage_recovery"

// CheckpointDamageEvidenceScope permits read-only inspection of a fenced
// checkpoint. The command digest binds the fresh challenge, receipt,
// diagnosis history and policy. This grant cannot authorize collection.
const CheckpointDamageEvidenceScope = "linux_checkpoint_damage_evidence"

// CheckpointCleanupInspectionScope allows a read-only diagnosis during a
// pending delete. It cannot authorize cleanup or retirement.
const CheckpointCleanupInspectionScope = "linux_checkpoint_cleanup_inspection"
