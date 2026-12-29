package audit

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kind is the type of one details value.
type Kind int

const (
	// String is an opaque token: printable ASCII without spaces, quotes or
	// backslashes, at most 128 bytes. Free text is never a details value
	// (design §2.3 rule 3).
	String Kind = iota + 1
	// Int is an integer within ±2^53, so JSON numbers round-trip exactly.
	Int
	// Bool is a boolean.
	Bool
)

// Spec is the registry entry of one action (design §2.2). Outcomes and
// Reasons are closed. A refusal uses RefusalReasons and only a suppression
// count, never the successful action's reasons or details.
//
// Completion marks the action completion-audited (§4.1): besides the
// admission by one of Actors, the node that settles the operation records
// the terminal outcome in its receipt transaction, as a second event linked
// by operation_id. A node event takes its outcome and details from
// Completion, never from Outcomes and Details.
type Spec struct {
	TargetKind     string
	Actors         []ActorKind
	Outcomes       []Outcome
	Reasons        []string
	RefusalReasons []string
	Details        map[string]Kind
	Completion     *Completion
}

// Completion is the node-actor terminal event of a completion-audited action.
type Completion struct {
	Outcomes []Outcome
	Details  map[string]Kind
}

// receiptCompletion is the completion of an action settled by one node
// receipt, identified by the receipt's SHA-256.
var receiptCompletion = &Completion{Outcomes: []Outcome{OutcomeSucceeded}, Details: map[string]Kind{"receipt_sha256": String}}

var (
	userActor = []ActorKind{ActorUser}
	nodeActor = []ActorKind{ActorNode}
	cliActor  = []ActorKind{ActorOperatorCLI}
	succeeded = []Outcome{OutcomeSucceeded}
	accepted  = []Outcome{OutcomeAccepted}
)

// Actions is the closed action registry. A slice that adds a producer adds
// its entry here; an unknown action is refused at write time.
var Actions = map[string]Spec{
	// Authentication (design §1.1). Login success and logout are lost today
	// when sessions are pruned at the next login. Refused logins need the
	// subject commitments of §4.4 (Q1) and the refusal policy (Q7).
	"auth.login":  {TargetKind: "session", Actors: userActor, Outcomes: succeeded},
	"auth.logout": {TargetKind: "session", Actors: userActor, Outcomes: succeeded},
	// Credential changes (design §1.1). The password change names its
	// auth_password_changes row and the OIDC unbind its auth_oidc_changes row;
	// never a password, hash, token, issuer or subject. Unbind is a host CLI
	// writer with direct database access, so its actor is operator_cli.
	// Each also revokes every session of the account, recorded as a second
	// event, auth.session.revoke_all, with the number of sessions it revoked.
	"auth.password.change":    {TargetKind: "user", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"password_change_id": String}},
	"auth.oidc.unbind":        {TargetKind: "user", Actors: cliActor, Outcomes: succeeded, Details: map[string]Kind{"change_id": String}},
	"auth.session.revoke_all": {TargetKind: "user", Actors: []ActorKind{ActorUser, ActorOperatorCLI}, Outcomes: succeeded, Details: map[string]Kind{"sessions_revoked": Int}},

	// Provisioning (design §1.2) through the admin API; each change commits
	// with its provisioning receipt, the event's operation. The email at
	// user.create and project names wait for the subject side table (Q1, Q3).
	"user.create":    {TargetKind: "user", Actors: userActor, Outcomes: succeeded},
	"user.disable":   {TargetKind: "user", Actors: userActor, Outcomes: succeeded},
	"project.create": {TargetKind: "project", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"owner_id": String}},
	"member.set":     {TargetKind: "membership", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"role": String, "previous_role": String}},
	"member.remove":  {TargetKind: "membership", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"previous_role": String}},

	// Administration with no actor today (design §1.2).
	"quota.machine.set":      {TargetKind: "project", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"machines": Int, "vcpus": Int, "memory_mib": Int, "disk_mib": Int, "pool_changed": Bool, "previous_machines": Int, "previous_vcpus": Int, "previous_memory_mib": Int, "previous_disk_mib": Int}},
	"quota.publication.set":  {TargetKind: "project", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"remote_mib": Int, "pending_limit": Int, "previous_remote_mib": Int, "previous_pending_limit": Int}},
	"node.capacity.set":      {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"vcpus": Int, "memory_mib": Int, "disk_mib": Int, "maintenance": Bool, "resource_policy_sha256": String, "previous_vcpus": Int, "previous_memory_mib": Int, "previous_disk_mib": Int, "previous_maintenance": Bool, "previous_resource_policy_sha256": String}},
	"artifact_policy.revoke": {TargetKind: "policy", Actors: userActor, Outcomes: succeeded},
	// The pool name is free text, so only the manifest digest is kept.
	"artifact_policy.create": {TargetKind: "policy", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"manifest_sha256": String}},
	// Checkpoint transition policies (design §1.2): the policy digest and
	// its helper pair; the pool name is free text and is not recorded.
	"transition_policy.create": {TargetKind: "policy", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"policy_sha256": String, "source_helper_sha256": String, "target_helper_sha256": String}},
	"transition_policy.revoke": {TargetKind: "policy", Actors: userActor, Outcomes: succeeded},
	// Template registration (design §1.2): the sizes, the artifact policy,
	// the network mode and the runtime profile digest. The name and pool are
	// free text and are not recorded.
	"template.register": {TargetKind: "template", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"artifact_policy_id": String, "vcpus": Int, "memory_mib": Int, "overhead_mib": Int, "disk_mib": Int, "snapshot_mib": Int, "network_mode": String, "runtime_profile_sha256": String}},

	// Nodes (design §1.6). Node revoke is the highest-value single gap.
	"node.revoke": {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Reasons: NodeRevokeReasons, Details: map[string]Kind{"previous_state": String, "holders_withdrawn": Int, "checkpoint_hold_leak": String, "checkpoint_holds": Int, "checkpoint_hold_disk_mib": Int}},
	// A typed maintenance-mode transition (design §2.2 node.maintenance.set):
	// the platform administrator, both modes and the transition's sequence in
	// node_maintenance_transitions. Leaving maintenance is a capacity change
	// (node.capacity.set).
	"node.maintenance.set": {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"from_mode": String, "to_mode": String, "sequence": Int}},

	// The two administrators approved this exact cross-project disclosure.
	"node.inventory.export": {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"second_admin_id": String, "install_plan_sha256": String, "inventory_sha256": String, "approval_sha256": String}},

	// Node-service upgrade §4.3. Issuance and follow-up events link by the
	// exact envelope digest. A refusal has no grant. A report records the receipt
	// even for a failed rollback or an already voided authorization.
	"node.upgrade.authorize": {
		TargetKind: "node", Actors: userActor, Outcomes: []Outcome{OutcomeSucceeded, OutcomeRefused},
		RefusalReasons: []string{"unauthorized", "conflict"},
		Details:        map[string]Kind{"authorization_sha256": String, "class": String, "generation_sha256": String, "target_artifacts_sha256": String, "expires_at": String},
	},
	"node.upgrade.heartbeat.register": {
		TargetKind: "node", Actors: userActor, Outcomes: succeeded,
		Details: map[string]Kind{"direction": String, "authorization_sha256": String, "plan_sha256": String, "generation_sha256": String},
	},
	"node.upgrade.heartbeat.confirm": {
		TargetKind: "node", Actors: userActor, Outcomes: succeeded,
		Details: map[string]Kind{"direction": String, "authorization_sha256": String, "plan_sha256": String, "generation_sha256": String},
	},
	"node.upgrade.reported": {TargetKind: "node", Actors: nodeActor, Outcomes: succeeded, Details: map[string]Kind{"authorization_sha256": String, "outcome": String, "receipt_sha256": String, "generation_sha256": String, "authorization_state": String}},
	"node.upgrade.expired":  {TargetKind: "node", Actors: []ActorKind{ActorSystem}, Outcomes: succeeded, Details: map[string]Kind{"authorization_sha256": String}},
	"node.upgrade.voided":   {TargetKind: "node", Actors: []ActorKind{ActorSystem}, Outcomes: succeeded, Reasons: []string{"uncordoned", "placement", "generation_changed"}, Details: map[string]Kind{"authorization_sha256": String}},

	"enrollment.ticket.issue":  {TargetKind: "ticket", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"reserved_node_id": String, "ttl_seconds": Int}},
	"enrollment.ticket.cancel": {TargetKind: "ticket", Actors: userActor, Outcomes: succeeded, Reasons: []string{"issuance_reply_lost", "withdrawn", "compromised"}},
	"enrollment.redeem":        {TargetKind: "node", Actors: nodeActor, Outcomes: succeeded, Details: map[string]Kind{"ticket_id": String, "csr_sha256": String}},
	"qualification.accept":     {TargetKind: "node", Actors: nodeActor, Outcomes: succeeded, Details: map[string]Kind{"challenge_id": String, "receipt_sha256": String, "generation_sha256": String}},

	// Node certificates (design §1.6). Every event targets the node, so its
	// identity history reads from one index range. Details hold IDs and
	// SHA-256 digests only (hex): certificate fingerprints, the CSR digest and
	// the issuing CA certificate's digest; never a token, its hash, a CSR or a
	// certificate. A rotation's actor is the node under the certificate it
	// presented (the predecessor); a recovery redeem is authorized by the
	// administrator's one-use ticket, so, like enrollment.redeem, its actor is
	// the node under the new certificate, with the ticket method.
	"certificate.rotate":          {TargetKind: "node", Actors: nodeActor, Outcomes: succeeded, Details: map[string]Kind{"fingerprint": String, "csr_sha256": String, "issuer_sha256": String}},
	"certificate.recovery.issue":  {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"recovery_id": String, "prior_fingerprint": String, "csr_sha256": String, "ttl_seconds": Int}},
	"certificate.recovery.redeem": {TargetKind: "node", Actors: nodeActor, Outcomes: succeeded, Details: map[string]Kind{"recovery_id": String, "prior_fingerprint": String, "fingerprint": String, "csr_sha256": String, "issuer_sha256": String}},
	"certificate.recovery.cancel": {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Reasons: []string{"issuance_reply_lost", "withdrawn", "compromised"}, Details: map[string]Kind{"recovery_id": String, "ticket_state": String}},

	// Node CA rotation (OPS-05 K2b, docs/design/authority-key-rotation.md
	// §6.1). Details hold public identities only: SHA-256 of the CA
	// certificate DER and of its SPKI. ".cutover" (K3) also counts the
	// nodes, and one ".cutover_exclusion" event per excluded node names it
	// (design §2.6) with its trust report class.
	"authority.node_ca.stage":             {TargetKind: "node_ca", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int, "from_ca_sha256": String, "from_spki_sha256": String, "to_ca_sha256": String, "to_spki_sha256": String}},
	"authority.node_ca.cutover":           {TargetKind: "node_ca", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int, "from_ca_sha256": String, "from_spki_sha256": String, "to_ca_sha256": String, "to_spki_sha256": String, "nodes": Int, "ready_nodes": Int, "excluded_nodes": Int}},
	"authority.node_ca.cutover_exclusion": {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int, "to_ca_sha256": String, "report": String}},
	"authority.node_ca.retire":            {TargetKind: "node_ca", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int, "previous_phase": String, "ca_sha256": String, "spki_sha256": String}},

	// Publication credential holders (SNP-06/SNP-13 S1,
	// docs/design/publication-credential-holders.md §3.1). Details hold the
	// node, the public destination identity and the role; never a credential.
	"publication.holder.grant":  {TargetKind: "credential_holder", Actors: userActor, Outcomes: succeeded, Details: holderDetails},
	"publication.holder.revoke": {TargetKind: "credential_holder", Actors: userActor, Outcomes: succeeded, Details: holderDetails},
	// S5: the bucket credential behind a revoked node's row was rotated.
	"publication.holder.rotated": {TargetKind: "credential_holder", Actors: userActor, Outcomes: succeeded, Details: holderDetails},

	// Machine lifecycle admissions (design §1.3). Stop and delete are also
	// completion-audited: the node's receipt records the second, linked event.
	"machine.create": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"template_id": String}},
	"machine.stop":   {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Completion: receiptCompletion},
	"machine.start":  {TargetKind: "machine", Actors: userActor, Outcomes: accepted},
	"machine.delete": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"stop_operation_id": String}, Completion: receiptCompletion},
	// RAM checkpoint suspend and resume (design §1.4), each completed by the
	// node's suspend or resume receipt. The idle controller suspends on the
	// policy issuer's behalf: its actor is the system component, the reason
	// is idle or max_runtime and details.issuer_id names the issuer. A wake
	// is a resume by the user whose access triggered it, with reason wake.
	"machine.suspend": {TargetKind: "machine", Actors: []ActorKind{ActorUser, ActorSystem}, Outcomes: accepted, Reasons: []string{"idle", "max_runtime"}, Details: map[string]Kind{"checkpoint_id": String, "issuer_id": String}, Completion: receiptCompletion},
	"machine.resume":  {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Reasons: []string{"wake"}, Details: map[string]Kind{"checkpoint_id": String, "retry": Bool}, Completion: receiptCompletion},

	// Snapshots and publications (design §1.4).
	"snapshot.create":    {TargetKind: "snapshot", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"machine_id": String}, Completion: receiptCompletion},
	"snapshot.delete":    {TargetKind: "snapshot", Actors: userActor, Outcomes: accepted, Completion: receiptCompletion},
	"snapshot.restore":   {TargetKind: "snapshot", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"machine_id": String}},
	"publication.create": {TargetKind: "publication", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"snapshot_id": String}, Completion: receiptCompletion},

	// Publication retention and restore (design §1.4). A tombstone and its
	// revoke settle their operation in their own transaction (remote
	// collection is later node work), so each is succeeded; the tombstone
	// keeps the grace and the publication state it tombstoned (a
	// canceled_dispatched one is collected as a sweep), the revoke the
	// tombstone it ended. A collection reassignment is a platform
	// administrator's move of a live tombstone's collection off its current
	// collector; the disposition the administrator asserted is the reason
	// code. A publication restore admits a new machine, named in details,
	// like snapshot.restore.
	"publication.tombstone":           {TargetKind: "publication", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"grace_seconds": Int, "publication_state": String}},
	"publication.tombstone_revoke":    {TargetKind: "publication", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"tombstone_operation_id": String}},
	"publication.collection.reassign": {TargetKind: "publication", Actors: userActor, Outcomes: succeeded, Reasons: CollectionReassignReasons, Details: map[string]Kind{"tombstone_operation_id": String, "from_node_id": String, "to_node_id": String, "collection_started": Bool}},
	"publication.restore":             {TargetKind: "publication", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"machine_id": String}},

	// User cancels and aborts (design §1.4). A cancel of an undispatched
	// publication completes in its transaction; a dispatched one is admitted
	// and completes on the node's release receipt, which settles the cancel
	// operation after the drain.
	"publication.cancel":        {TargetKind: "publication", Actors: userActor, Outcomes: []Outcome{OutcomeAccepted, OutcomeSucceeded}, Details: map[string]Kind{"publication_operation_id": String}, Completion: receiptCompletion},
	"publication.restore.abort": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"restore_operation_id": String}},
	// A node's fifth counted import failure of a publication restore
	// (SNP-56 (a)) admits the abort that releases it; the operation is the
	// abort and class is the closed terminal class, never error text.
	"publication.restore.failed":  {TargetKind: "machine", Actors: nodeActor, Outcomes: accepted, Details: map[string]Kind{"restore_operation_id": String, "class": String}},
	"checkpoint.discovery.cancel": {TargetKind: "checkpoint", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"machine_id": String, "suspend_operation_id": String}},
	"checkpoint.resume.abort":     {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"checkpoint_id": String}},
	// CKP-10 S2: a project writer's damage fence of a held resume; reason
	// is the class-level tenant reason.
	"checkpoint.damage.fence": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"checkpoint_id": String, "reason": String}},
	// CKP-10 S2, owner decision Q5: a completed D4 or D7 fence is a
	// security incident; node_mode is the node's mode before the cordon.
	"checkpoint.damage.incident": {TargetKind: "machine", Actors: []ActorKind{ActorSystem}, Outcomes: succeeded, Details: map[string]Kind{"checkpoint_id": String, "class": String, "node_id": String, "node_mode": String}},
	// A project writer's abort of a suspend that failed after its durable
	// intent (CKP-105 follow-up S4); the node's abort receipt completes it.
	"checkpoint.suspend.abort":  {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"checkpoint_id": String}, Completion: receiptCompletion},
	"checkpoint.machine.delete": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"checkpoint_id": String}},

	// Checkpoint operator route admissions (design §2.2): one action per
	// route family, with the operations action in details.family. The node
	// receipt that settles each one is a completion event (§4.1).
	"checkpoint.dispose":      {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	"checkpoint.repair":       {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	"checkpoint.retire":       {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	"checkpoint.cold_recover": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	"checkpoint.transition":   {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	"reboot.collect":          {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: operatorDetails},
	// The other platform-administrator and step-up operator routes of the
	// checkpoint and reboot families (design §2.2 checkpoint.transition.* and
	// reboot.*). A transition preparation is the administrator's attestation
	// of the evidence (succeeded: it is stored, and the node accepts it
	// later); an ownership observation issues a signed grant for a helper
	// read on the host and names the resume operation it observes. A
	// recovery root registration targets the node. A reboot retirement is the
	// project writer's acknowledged loss of process state that fences the
	// machine, naming the retirement it supersedes, if any. A collection
	// repair opens the next authority window of a reboot collection.
	"checkpoint.transition.prepare": {TargetKind: "machine", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"preparation_id": String, "checkpoint_id": String, "policy_id": String, "artifact_policy_id": String, "evidence_sha256": String}},
	"checkpoint.transition.observe": {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"checkpoint_id": String, "challenge_id": String}},
	"reboot.root.register":          {TargetKind: "node", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"registration_id": String, "registration_sha256": String, "graph_sha256": String}},
	"reboot.retire":                 {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"registration_id": String, "fence_epoch": Int, "superseded_operation_id": String}},
	"reboot.collect.repair":         {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"generation": Int, "repair_sha256": String}},

	// Guest access whose record is pruned or overwritten today (design §1.3).
	"exec.start":                {TargetKind: "machine", Actors: userActor, Outcomes: accepted, Details: map[string]Kind{"exec_id": String, "command_sha256": String}},
	"terminal.attach":           {TargetKind: "machine", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"terminal_session_id": String, "attachment_id": String}},
	"preview.customer.reserve":  {TargetKind: "preview_binding", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int}},
	"preview.customer.issue":    {TargetKind: "preview_binding", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int}},
	"preview.customer.verify":   {TargetKind: "preview_binding", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"generation": Int}},
	"preview.customer.withdraw": {TargetKind: "preview_binding", Actors: userActor, Outcomes: succeeded, Reasons: []string{"revoked", "proof_expired", "delegation_changed", "ownership_lost", "invalid_tls"}, Details: map[string]Kind{"generation": Int}},
	"preview.attach":            {TargetKind: "machine", Actors: userActor, Outcomes: succeeded, Details: map[string]Kind{"preview_route_id": String, "browser_session_id": String, "attachment_id": String}},
}

// operatorDetails are the details of a checkpoint operator admission.
var operatorDetails = map[string]Kind{"family": String}

var holderDetails = map[string]Kind{"node_id": String, "backend_id": String, "backend_config_sha256": String, "backend_scope": String, "role": String}

// Node revoke reason codes. The set is closed; none is the empty code.
const (
	RevokeCompromised  = "compromised"
	RevokeDecommission = "decommission"
	RevokeOther        = "other"
)

// NodeRevokeReasons is the closed set of optional node revoke reasons.
var NodeRevokeReasons = []string{RevokeCompromised, RevokeDecommission, RevokeOther}

// CollectionReassignReasons is the closed set of source dispositions an
// administrator asserts to reassign publication collection (the values of
// machines.CollectionSourceRevoked and CollectionSourceDeclaredLost).
var CollectionReassignReasons = []string{"source_revoked", "source_declared_lost"}

var (
	actionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	keyPattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	tokenPattern  = regexp.MustCompile(`^[A-Za-z0-9_.:/@+=-]{0,128}$`)
	reasonPattern = regexp.MustCompile(`^[a-z0-9_.]{0,64}$`)
)

const maxSafeInt = 1<<53 - 1

// validate checks one filled event against the registry.
func validate(e Event) (Spec, error) {
	spec, ok := Actions[e.Action]
	if !ok || len(e.Action) > 64 || !actionPattern.MatchString(e.Action) {
		return Spec{}, fmt.Errorf("%w: unknown action", ErrInvalidEvent)
	}
	if e.Outcome == OutcomeRefused {
		// Select the refusal contract on the local copy. Do not extend the
		// grant contract with optional refusal fields or vice versa.
		if e.ReasonCode == "" || len(e.Details) != 1 {
			return Spec{}, fmt.Errorf("%w: %s refusal", ErrInvalidEvent, e.Action)
		}
		spec.Reasons = spec.RefusalReasons
		spec.Details = map[string]Kind{"suppressed": Int}
	}
	// Only a consumed rollback heartbeat identifies an operator archive.
	// Keep registration and forward event contracts unchanged.
	if e.Action == "node.upgrade.heartbeat.confirm" && e.Details["direction"] == "rollback" {
		spec.Details = maps.Clone(spec.Details)
		spec.Details["confirmation_sha256"] = String
	}
	outcomes, details := spec.Outcomes, spec.Details
	if e.ActorKind == ActorNode && spec.Completion != nil && !slices.Contains(spec.Actors, ActorNode) {
		outcomes, details = spec.Completion.Outcomes, spec.Completion.Details
		if e.OperationID == "" {
			return Spec{}, fmt.Errorf("%w: %s completion without operation", ErrInvalidEvent, e.Action)
		}
	} else if !slices.Contains(spec.Actors, e.ActorKind) {
		return Spec{}, fmt.Errorf("%w: %s actor or outcome", ErrInvalidEvent, e.Action)
	}
	if !slices.Contains(outcomes, e.Outcome) {
		return Spec{}, fmt.Errorf("%w: %s actor or outcome", ErrInvalidEvent, e.Action)
	}
	if e.ActorKind == ActorAnonymous {
		if e.ActorID != "" {
			return Spec{}, fmt.Errorf("%w: anonymous actor with an ID", ErrInvalidEvent)
		}
	} else if e.ActorID == "" {
		return Spec{}, fmt.Errorf("%w: %s without actor", ErrInvalidEvent, e.Action)
	}
	if e.ReasonCode != "" && (!reasonPattern.MatchString(e.ReasonCode) || !slices.Contains(spec.Reasons, e.ReasonCode)) {
		return Spec{}, fmt.Errorf("%w: %s reason", ErrInvalidEvent, e.Action)
	}
	switch e.AuthnMethod {
	case AuthnPassword, AuthnOIDC, AuthnBootstrap, AuthnSession, AuthnNodeMTLS, AuthnTicket, AuthnLocalCLI, AuthnAPIKey, AuthnNone:
	default:
		return Spec{}, fmt.Errorf("%w: authn method", ErrInvalidEvent)
	}
	if (e.ActorKind == ActorNode) != (len(e.NodeCertFingerprint) == 32) || (len(e.NodeCertFingerprint) != 0 && len(e.NodeCertFingerprint) != 32) {
		return Spec{}, fmt.Errorf("%w: node fingerprint", ErrInvalidEvent)
	}
	for _, f := range []struct {
		v   string
		max int
	}{{e.ActorID, 128}, {e.AuthSessionID, 128}, {e.ProjectID, 128}, {e.TargetID, 257}, {e.OperationID, 128}, {e.RequestID, 128}} {
		if !validText(f.v, f.max) {
			return Spec{}, fmt.Errorf("%w: %s field", ErrInvalidEvent, e.Action)
		}
	}
	if e.TargetID == "" {
		return Spec{}, fmt.Errorf("%w: %s without target", ErrInvalidEvent, e.Action)
	}
	for k, v := range e.Details {
		kind, ok := details[k]
		if !ok || !keyPattern.MatchString(k) {
			return Spec{}, fmt.Errorf("%w: %s unknown details key", ErrInvalidEvent, e.Action)
		}
		switch kind {
		case String:
			s, ok := v.(string)
			if !ok || !tokenPattern.MatchString(s) {
				return Spec{}, fmt.Errorf("%w: %s details %q", ErrInvalidEvent, e.Action, k)
			}
		case Int:
			var n int64
			switch x := v.(type) {
			case int:
				n = int64(x)
			case int64:
				n = x
			default:
				return Spec{}, fmt.Errorf("%w: %s details %q", ErrInvalidEvent, e.Action, k)
			}
			if n > maxSafeInt || n < -maxSafeInt || (e.Outcome == OutcomeRefused && n < 0) {
				return Spec{}, fmt.Errorf("%w: %s details %q", ErrInvalidEvent, e.Action, k)
			}
		case Bool:
			if _, ok := v.(bool); !ok {
				return Spec{}, fmt.Errorf("%w: %s details %q", ErrInvalidEvent, e.Action, k)
			}
		default:
			return Spec{}, fmt.Errorf("%w: %s details %q", ErrInvalidEvent, e.Action, k)
		}
	}
	if e.Action == "node.inventory.export" {
		second, _ := e.Details["second_admin_id"].(string)
		if e.expected == nil || e.expected.schema == "" || e.expected.seq < 1 || e.expected.hash == [32]byte{} ||
			e.window == nil || !e.window.end.After(e.window.start) || e.window.end.Sub(e.window.start) > 5*time.Minute ||
			!e.PlatformAdmin || second == "" || second == e.ActorID || e.ProjectID != "" || e.TargetID == "" || !upgradeDigestPattern.MatchString(e.OperationID) {
			return Spec{}, ErrInvalidEvent
		}
		for _, k := range []string{"install_plan_sha256", "inventory_sha256", "approval_sha256"} {
			d, _ := e.Details[k].(string)
			if !upgradeDigestPattern.MatchString(d) {
				return Spec{}, ErrInvalidEvent
			}
		}
	}
	if strings.HasPrefix(e.Action, "node.upgrade.") && !validUpgradeEvent(e, spec) {
		return Spec{}, fmt.Errorf("%w: %s evidence", ErrInvalidEvent, e.Action)
	}
	return spec, nil
}

var upgradeDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Upgrade evidence requires every declared field. The registry has already
// checked the field types, actor kind, outcome and allowed reason codes.
func validUpgradeEvent(e Event, spec Spec) bool {
	if e.ProjectID != "" || len(e.Details) != len(spec.Details) || e.PlatformAdmin != (e.ActorKind == ActorUser) {
		return false
	}
	for k, v := range e.Details {
		if strings.HasSuffix(k, "_sha256") && !upgradeDigestPattern.MatchString(v.(string)) {
			return false
		}
	}
	switch e.Action {
	case "node.upgrade.authorize":
		if e.Outcome == OutcomeRefused {
			return len(e.TargetID) <= 128 && e.AuthnMethod == AuthnSession && e.AuthSessionID != "" && e.OperationID == ""
		}
		switch e.AuthnMethod {
		case AuthnSession:
			if e.AuthSessionID == "" {
				return false
			}
		case AuthnNone:
			if e.AuthSessionID != "" {
				return false
			}
		case AuthnPassword, AuthnOIDC, AuthnAPIKey:
		default:
			return false
		}
		raw := e.Details["expires_at"].(string)
		expiry, err := time.Parse(time.RFC3339Nano, raw)
		return e.Details["class"] == "ii" && err == nil && !expiry.IsZero() && expiry.UTC().Format(time.RFC3339Nano) == raw
	case "node.upgrade.heartbeat.register", "node.upgrade.heartbeat.confirm":
		return e.AuthnMethod == AuthnSession && e.AuthSessionID != "" && e.OperationID == "" &&
			(e.Details["direction"] == "forward" || e.Details["direction"] == "rollback")
	case "node.upgrade.reported":
		if e.AuthnMethod != AuthnNodeMTLS || e.ActorID != e.TargetID || e.AuthSessionID != "" ||
			(e.Details["authorization_state"] != "open" && e.Details["authorization_state"] != "voided") {
			return false
		}
		switch e.Details["outcome"] {
		case "completed", "rolled_back", "node_unverified", "rollback_failed":
			return true
		}
	case "node.upgrade.expired", "node.upgrade.voided":
		return e.AuthnMethod == AuthnNone && e.AuthSessionID == "" && (e.Action != "node.upgrade.voided" || e.ReasonCode != "")
	}
	return false
}
