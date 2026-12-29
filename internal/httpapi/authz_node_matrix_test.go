package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
)

// authzNodeRoute is one row of the cross-node authorization matrix (SEC-05):
// a node mTLS route probed by another node's valid certificate naming the
// victim node's records, and by certificates that must not authenticate at
// all (stranger, retired, ended overlap, forged serial, expired, revoked).
// TestAuthzNodeMatrixCoversEveryNodeRoute keeps the table equal to every
// node route literal of the dispatcher, the way
// TestAuthzMatrixCoversEveryDispatcherRoute does for browser routes.
type authzNodeRoute struct {
	Path string
	// Body is the JSON request body. Placeholders: {id} and {sha} are the
	// Resource record's identifier and command hash (a fresh unknown pair for
	// the ghost probe), {key} is a fresh 32-hex key, {seq} a fresh heartbeat
	// sequence, {gen} the generation both nodes report, {observation} and {stop} a
	// self-consistent runtime observation and stop result for {id}/{sha}.
	// Empty only for WebSocket routes (authzNodeSockets).
	Body string
	// Resource names the victim record {id} refers to (authzNodeResources).
	// Empty means the route is scoped by the certificate alone (next,
	// heartbeat, rotation, sockets): the probe then checks that the other
	// node's answer carries none of the victim's identifiers.
	Resource string
	// Reach is empty when the victim's own certificate, sending the same
	// body, must get a different answer than the other node: the probe then
	// provably reaches the node-bound lookup, so dropping the identity check
	// changes the other node's answer. Otherwise it names why the matrix
	// cannot reach that lookup (authzNodeReachReasons); a row whose reason no
	// longer holds (the victim's answer differs) fails, so the table stays
	// exact.
	Reach string
	// NotFound is the exact answer ("<status> <body>") of a route that
	// answers an unknown identifier with a 2xx "not found" instead of a
	// refusal; the other node's answer must equal it. Empty: a 4xx.
	NotFound string
	// Receipt names the host execution or receipt the body carries
	// (authzNodeReceipts); Body is then "{receipt}". The receipt is valid
	// for the command it embeds, so the store's self-consistency check
	// passes and the request reaches the record lookup. A receipt built from
	// the variant's {id} (exec, file) is probed like any row; one that names
	// the victim's records by the fixed identifiers of internal/transitiontest
	// is probed unknown with the same body sent before the fixture seeds
	// those records (SEC-63).
	Receipt string
}

const (
	bodyOp         = `{"operation_id":"{id}","command_sha256":"{sha}"}`
	bodyCheckpoint = `{"checkpoint_id":"{id}","command_sha256":"{sha}"}`

	// reachIdle: certificate-scoped route with no pending victim work of
	// this family in the fixture, so the victim's answer names nothing either.
	reachIdle = "idle: no pending victim work of this family"
	// reachSocket: a WebSocket route; the recorder cannot upgrade, so only
	// the identity refusals before the upgrade are compared.
	reachSocket = "socket: identity refusals only"
	// reachToken: one-shot token routes ignore the client certificate.
	reachToken = "token: authenticated by a one-shot token, not the certificate"
	// reachOwnState: certificate-scoped route answering the caller's own
	// state with the same shape for every node; the leak check alone applies.
	reachOwnState = "own-state: answers the caller's own state"
)

var authzNodeReachReasons = []string{reachIdle, reachSocket, reachToken, reachOwnState}

// authzNodeResources are the victim records a row can name. Each is a real
// row of the victim node in the integration fixture.
var authzNodeResources = map[string]string{
	"start":         "the running machine's start operation and command hash",
	"checkpoint":    "the suspending checkpoint of the second machine",
	"publication":   "the pending publication",
	"exec":          "the guest exec and its command hash",
	"exec-job":      "the guest exec job and its command hash",
	"file":          "the guest file operation and its command hash",
	"qualification": "the victim's accepted qualification (its key is its challenge ID); its generation and receipt digest are those of transitiontest.QualificationProvenance",

	// The installed transition of a second victim checkpoint, seeded from the
	// internal/transitiontest fixtures (SEC-63).
	"transition-resume":               "the transition's resume attempt (its checkpoint's resume operation)",
	"transition-preparation":          "the transition's evidence preparation, naming the victim node",
	"transition-terminal":             "the transition's terminal (never-launched) retirement",
	"transition-disposal":             "the disposal of the terminal retirement's copy",
	"transition-ambiguous":            "the transition's ambiguous retirement",
	"transition-ambiguous-disposal":   "the disposal of the ambiguous retirement's copy",
	"transition-predecessor-disposal": "the disposal of the transition's predecessor copy",
	"transition-cleanup":              "the transition's cleanup",
	"transition-collect":              "the transition's collection",
	"transition-observation":          "the transition's pending ownership observation challenge",
	"resume-retirement":               "that checkpoint's ordinary resume retirement",
	"resume-disposal":                 "the pending disposal of that retirement's copy",
	"ordinary-recovery":               "the ordinary recovery of that checkpoint's bound ordinary resume",
	"ordinary-disposal":               "the disposal of that recovery's copy",
	"ordinary-cleanup":                "the source cleanup after that disposal",
	"ordinary-recovery-repair":        "the pending first repair of that recovery",
	"ordinary-disposal-repair":        "the pending first repair of that disposal",
	"ordinary-cleanup-repair":         "the pending first repair of that cleanup",
	"cold":                            "a completed cold recovery of that checkpoint under transitiontest.ColdOperationID (placeholder command and receipt, refused after the node binding)",
	"transition-checkpoint":           "that retired checkpoint itself, under its internal/transitiontest identifier",
	"checkpoint-cleanup":              "that checkpoint's cleanup operation (placeholder command, refused after the node binding)",

	// Records in the state the route accepts (SEC-63).
	"snapshot-delete":        "a deleting snapshot's pending delete operation and command hash",
	"exec-pending":           "a pending guest exec inside its window and its command hash",
	"exec-retirement":        "an acknowledged exec helper retirement of the start operation",
	"publication-tombstoned": "a released publication with a dispatch (placeholder command) and a live tombstone collected by the victim",

	// The reboot recovery family on a fenced machine of its own (SEC-63):
	// a root registration, a pending retirement under it and a collection of
	// that retirement. Registration, graph, fence and commands are
	// placeholders: every reboot node route binds the record's node before
	// it decodes them, so the victim is refused after that binding.
	"reboot-registration": "a recovery root registration of the victim (placeholder registration and graph)",
	"reboot-retirement":   "a pending reboot retirement under that registration (placeholder fence and command)",
	"reboot-collection":   "a reboot storage collection of that retirement (placeholder command)",
	// CKP-105 follow-up S5b: an admitted R4 residue disposal of the
	// transition fixture's checkpoint, with no receipt.
	"suspend-residue-disposal": "the R4 residue disposal admitted on the transition fixture's checkpoint",
}

// authzNodeReceipts are the receipts a row can carry. Each is built by the
// integration fixture from internal/transitiontest and is valid for the
// command it embeds; that command names the victim records above.
var authzNodeReceipts = map[string]string{
	"transition-resume-execution":               "the resume command's authorized execution",
	"transition-resume-result":                  "the resume command's launched receipt",
	"transition-terminal-execution":             "the terminal retirement's execution",
	"transition-terminal-result":                "the terminal retirement's receipt",
	"transition-disposal-execution":             "the terminal copy disposal's execution",
	"transition-disposal-result":                "the terminal copy disposal's receipt",
	"transition-ambiguous-execution":            "the ambiguous retirement's execution",
	"transition-ambiguous-result":               "the ambiguous retirement's receipt",
	"transition-ambiguous-disposal-execution":   "the ambiguous copy disposal's execution",
	"transition-ambiguous-disposal-result":      "the ambiguous copy disposal's receipt",
	"transition-predecessor-disposal-execution": "the predecessor copy disposal's execution",
	"transition-predecessor-disposal-result":    "the predecessor copy disposal's receipt",
	"transition-cleanup-result":                 "the cleanup receipt",
	"transition-collect-result":                 "the collection receipt",
	"transition-observation-result":             "the ownership observation, under a CP-signed launch grant",
	"transition-resume-failure":                 "a typed failure report of the transition's own resume attempt",
	"resume-retirement-execution":               "the resume retirement's execution",
	"resume-retirement-result":                  "the resume retirement's receipt",
	"resume-retirement-refusal":                 "a helper refusal of the resume retirement",
	"resume-disposal-execution":                 "the retirement copy disposal's execution",
	"resume-disposal-result":                    "the retirement copy disposal's receipt",
	"refusal-result":                            "a prelaunch refusal observation of the resume retirement's resume",
	"damage-startup":                            "a disk boot after fencing the resume retirement attempt",
	"damage-observation":                        "a D1 damage diagnosis of the resume retirement's resume (CKP-10 S1)",
	"damage-fence-result":                       "a damage fence receipt of the resume retirement's resume (CKP-10 S2)",
	"abort-result":                              "the abort of that resume and its receipt",
	"ordinary-recovery-execution":               "the ordinary recovery's execution",
	"ordinary-recovery-result":                  "the ordinary recovery's receipt",
	"ordinary-disposal-execution":               "the ordinary copy disposal's execution",
	"ordinary-disposal-result":                  "the ordinary copy disposal's receipt",
	"ordinary-cleanup-execution":                "the ordinary source cleanup's execution",
	"ordinary-cleanup-result":                   "the ordinary source cleanup's receipt",
	"ordinary-recovery-repair-execution":        "the recovery repair's execution",
	"ordinary-recovery-repair-result":           "the recovery repair's receipt",
	"ordinary-disposal-repair-execution":        "the disposal executed under its repair",
	"ordinary-cleanup-repair-execution":         "the cleanup executed under its repair",
	"exec-retirement":                           "a helper retirement command of the variant's owner operation and its receipt",
	"exec-result":                               "the victim exec's command and a completed result",
	"file-result":                               "the victim file's command and a completed result",
	// The ordinary checkpoint lifecycle and cold recovery of the transition's
	// checkpoint (internal/transitiontest/lifecycle.go).
	"suspend-result":                  "the checkpoint's suspension receipt",
	"discovery-result":                "the checkpoint's compatibility discovery",
	"collect-result":                  "the checkpoint's collection receipt",
	"cleanup-result":                  "the checkpoint's source cleanup receipt",
	"resume-result":                   "the launched receipt of the checkpoint's bound ordinary resume",
	"recovery-observation":            "a dead-resume observation of that resume",
	"suspend-recovery-observation":    "an owner-lost suspend recovery observation of the variant's checkpoint",
	"suspend-abort-result":            "a running-unpublished suspend abort receipt of the variant's checkpoint",
	"suspend-residue-disposal-result": "the helper receipt of that R4 residue disposal",
	"cold-result":                     "the cold recovery's fresh-boot receipt",
	"cold-disposal-result":            "the cold attempt's disposal receipt",
	"cold-launch-recovery-result":     "the cold executor collection receipt",
	"cold-contained-recovery-result":  "the contained cold cgroup collection receipt",
	// Publication export and restore-abort requests built per variant from
	// {id} (internal/transitiontest/publication.go).
	"publication-result":               "an export result of the variant's publication",
	"publication-release":              "the helper's verified release receipt of that export",
	"publication-drain":                "a cancellation of that export",
	"publication-cancellation-release": "that cancellation and the helper's canceled release receipt",
	"publication-cancellation-refusal": "a typed refusal of that cancellation",
	"publication-journal-retirement":   "a journal retirement of that export's released record",
	"restore-abort":                    "an abort of the variant's publication restore operation",
	"restore-abort-result":             "that abort and the node's removal receipt",
	// Host qualification evidence built per variant from {id}
	// (internal/transitiontest/qualification.go).
	"qualification-result":     "a valid qualification smoke of the variant's challenge on the target root generation (not the node's)",
	"qualification-provenance": "the provenance record of the variant's challenge on the lane generation the victim reports",
	// Reboot requests carrying a valid generation observation, per variant.
	"reboot-confirmation":             "a confirmation of the variant's registration with a valid lane generation observation",
	"reboot-collection-authorization": "an authorization request of the variant's collection with that observation",
}

var authzNodeRoutes = []authzNodeRoute{
	// Lifecycle commands (nodes.go).
	{Path: "/v1/nodes/commands/next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/commands/ack", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/commands/authorize-start", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/commands/desired", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/commands/authorize-stop", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/commands/stopped", Body: `{stop}`, Resource: "start"},
	{Path: "/v1/nodes/commands/authorize-delete", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/commands/deleted", Body: `{"receipt":{"version":1,"scope":"persistent_linux_delete","original_operation_id":"{id}","command_sha256":"{sha}","delete_operation_id":"{key}","profile_sha256":"{gen}","deleted_at":"2026-01-01T00:00:00Z","runtime_stopped":true,"disks_removed":true}}`, Resource: "start"},
	{Path: "/v1/nodes/commands/observe", Body: `{observation}`, Resource: "start"},
	// INS-40: the victim records a dead-VMM class for its running machine;
	// the other node gets loadCommand's unknown-operation refusal.
	{Path: "/v1/nodes/commands/vmm-exit", Body: `{"version":1,"operation_id":"{id}","command_sha256":"{sha}","class":"oom_killed_own_limit"}`, Resource: "start"},
	{Path: "/v1/nodes/commands/lifecycle-priority", Body: `{"after":""}`, Reach: reachIdle},
	// Heartbeat, rotation and qualification (nodes.go, qualification_provenance.go).
	// The heartbeat reports the generation both nodes already hold ({gen}): a
	// heartbeat without one clears reported_generation and the qualification,
	// and every later victim probe would then answer a de-qualified node's
	// refusal instead of reaching its record (#661 review).
	{Path: "/v1/nodes/heartbeat", Body: `{"sequence":{seq},"capabilities":{"host_generation_sha256":"{gen}"}}`},
	{Path: "/v1/nodes/rotate", Body: `{"rotation_key":"{key}","csr_pem":""}`, Reach: reachOwnState},
	{Path: "/v1/nodes/rotate/ack", Body: `{"rotation_key":"{key}","csr_pem":""}`, Reach: reachOwnState},
	{Path: "/v1/nodes/qualification/status", Body: `{"key":"{id}"}`, Resource: "qualification", NotFound: `200 {"found":false}`},
	{Path: "/v1/nodes/qualification/retire", Body: `{"key":"{id}","retirement_key":"{key}","challenge_id":"{key}","epoch":1,"generation_sha256":"{gen}"}`, Resource: "qualification"},
	{Path: "/v1/nodes/qualification/challenge", Body: `{"key":"{key}","generation_sha256":"{gen}"}`, Reach: reachOwnState},
	// A valid smoke of the victim's accepted challenge on another generation:
	// the victim reaches its challenge (409 conflict, the generation), the
	// other node misses it exactly like an unknown challenge (409 unavailable).
	{Path: "/v1/nodes/qualification/result", Body: `{receipt}`, Resource: "qualification", Receipt: "qualification-result"},
	// The exact provenance of the victim's accepted qualification: the victim
	// gets its signed acceptance, the other node the unknown 409.
	{Path: "/v1/nodes/qualification/provenance-authorize", Body: `{receipt}`, Resource: "qualification", Receipt: "qualification-provenance"},
	// One-shot token redemption.
	{Path: "/v1/node-enrollments/redeem", Body: `{"token":"{key}","csr_pem":""}`, Reach: reachToken},
	{Path: "/v1/node-certificate-recoveries/redeem", Body: `{"token":"{key}","csr_pem":""}`, Reach: reachToken},
	// Relay sockets.
	{Path: "/v1/nodes/terminal-relay", Reach: reachSocket},
	{Path: "/v1/nodes/preview-relay", Reach: reachSocket},
	{Path: "/v1/nodes/preview-data", Reach: reachSocket},
	{Path: "/v1/nodes/file-stream-relay", Reach: reachSocket},
	{Path: "/v1/nodes/file-stream-data", Reach: reachSocket},
	{Path: "/v1/nodes/desktop-relay", Reach: reachSocket},
	{Path: "/v1/nodes/desktop-data", Reach: reachSocket},
	// Guest exec, exec jobs and files.
	{Path: "/v1/nodes/exec/next", Body: authzEmpty},
	{Path: "/v1/nodes/exec/authorize", Body: `{"exec_id":"{id}","command_sha256":"{sha}"}`, Resource: "exec-pending"},
	{Path: "/v1/nodes/exec/complete", Body: `{receipt}`, Resource: "exec", Receipt: "exec-result"},
	{Path: "/v1/nodes/exec/retirement-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/exec/retirement-authorize", Body: `{receipt}`, Resource: "exec-retirement", Receipt: "exec-retirement"},
	{Path: "/v1/nodes/exec/retirement-complete", Body: `{receipt}`, Resource: "exec-retirement", Receipt: "exec-retirement"},
	{Path: "/v1/nodes/exec/retirement-ack", Body: `{receipt}`, Resource: "exec-retirement", Receipt: "exec-retirement"},
	{Path: "/v1/nodes/exec-jobs/next", Body: authzEmpty},
	{Path: "/v1/nodes/exec-jobs/authorize", Body: `{"job_id":"{id}","command_sha256":"{sha}","action":"start"}`, Resource: "exec-job"},
	{Path: "/v1/nodes/exec-jobs/report", Body: `{"job_id":"{id}","command_sha256":"{sha}","observation":{}}`, Resource: "exec-job"},
	{Path: "/v1/nodes/files/next", Body: authzEmpty},
	{Path: "/v1/nodes/files/authorize", Body: `{"file_id":"{id}","command_sha256":"{sha}"}`, Resource: "file"},
	{Path: "/v1/nodes/files/complete", Body: `{receipt}`, Resource: "file", Receipt: "file-result"},
	// Snapshots.
	{Path: "/v1/nodes/snapshots/next", Body: authzEmpty},
	{Path: "/v1/nodes/snapshots/authorize", Body: bodyOp, Resource: "snapshot-delete"},
	{Path: "/v1/nodes/snapshots/complete", Body: `{"version":1,"operation_id":"{id}","command_sha256":"{sha}","snapshot_id":"{key}","state":"ready","manifest_sha256":"{gen}"}`, Resource: "snapshot-delete"},
	// Publications and publication restores.
	{Path: "/v1/nodes/publications/next", Body: authzEmpty},
	{Path: "/v1/nodes/publications/authorize", Body: `{"publication_id":"{id}","command_sha256":"{sha}","scope":"linux_snapshot_export_begin"}`, Resource: "publication"},
	{Path: "/v1/nodes/publications/complete", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-result"},
	{Path: "/v1/nodes/publications/released", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-release"},
	{Path: "/v1/nodes/publications/cancellation-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/publications/cancellation-get", Body: `{"publication_id":"{id}","command_sha256":"{sha}"}`, Resource: "publication"},
	{Path: "/v1/nodes/publications/drained", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-drain"},
	{Path: "/v1/nodes/publications/cancellation-released", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-cancellation-release"},
	{Path: "/v1/nodes/publications/cancellation-refused", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-cancellation-refusal"},
	{Path: "/v1/nodes/publications/journal-retire", Body: `{receipt}`, Resource: "publication-tombstoned", Receipt: "publication-journal-retirement"},
	{Path: "/v1/nodes/publications/collection-next", Body: authzEmpty, Reach: reachIdle},
	// A fresh tombstone operation: the victim reaches its own tombstone and
	// gets 409 for the other operation; the other node is refused at the
	// collector binding exactly like an unknown publication.
	{Path: "/v1/nodes/publications/collection-page", Body: `{"publication_id":"{id}","tombstone_operation_id":"{key}","plan_sha256":"{sha}","attempt":1,"index":1}`, Resource: "publication-tombstoned"},
	{Path: "/v1/nodes/publications/collection-progress", Body: `{"publication_id":"{id}","tombstone_operation_id":"{key}","plan_sha256":"{sha}","attempt":1,"progress":{}}`, Resource: "publication-tombstoned"},
	{Path: "/v1/nodes/publications/collection-complete", Body: `{"publication_id":"{id}","tombstone_operation_id":"{key}","plan_sha256":"{sha}","report":{}}`, Resource: "publication-tombstoned"},
	{Path: "/v1/nodes/publication-restores/authorize", Body: `{"operation_id":"{id}","command_sha256":"{sha}","scope":"linux_publication_restore_begin"}`, Resource: "start"},
	{Path: "/v1/nodes/publication-restores/abort-get", Body: bodyOp, Resource: "start"},
	{Path: "/v1/nodes/publication-restores/failure", Body: `{"version":1,"operation_id":"{id}","command_sha256":"{sha}","attempt_id":"{key}","class":"integrity_mismatch"}`, Resource: "start"},
	{Path: "/v1/nodes/publication-restores/abort-drain", Body: `{receipt}`, Resource: "start", Receipt: "restore-abort"},
	{Path: "/v1/nodes/publication-restores/abort-authorize", Body: `{receipt}`, Resource: "start", Receipt: "restore-abort"},
	{Path: "/v1/nodes/publication-restores/abort-complete", Body: `{receipt}`, Resource: "start", Receipt: "restore-abort-result"},
	// Reboot retirement and collection (reboot_retirement.go).
	// Every route binds the record's node first and checks a preparation or
	// result against the stored command only after that binding, so a body
	// naming the record reaches it; only confirm validates its generation
	// observation before (SEC-63).
	{Path: "/v1/nodes/recovery/prepare-authorize", Body: `{"operation_id":"{id}"}`, Resource: "reboot-retirement"},
	{Path: "/v1/nodes/recovery/prepared-authorize", Body: `{"operation_id":"{id}"}`, Resource: "reboot-retirement"},
	{Path: "/v1/nodes/recovery/authorize", Body: `{"operation_id":"{id}"}`, Resource: "reboot-retirement"},
	{Path: "/v1/nodes/recovery/complete", Body: `{"operation_id":"{id}","result":{}}`, Resource: "reboot-retirement"},
	{Path: "/v1/nodes/recovery/receipt", Body: `{"operation_id":"{id}"}`, Resource: "reboot-retirement"},
	{Path: "/v1/nodes/recovery/confirm", Body: `{receipt}`, Resource: "reboot-registration", Receipt: "reboot-confirmation"},
	{Path: "/v1/nodes/recovery/collection/authorize", Body: `{receipt}`, Resource: "reboot-collection", Receipt: "reboot-collection-authorization"},
	{Path: "/v1/nodes/recovery/collection/complete", Body: `{"operation_id":"{id}","result":{}}`, Resource: "reboot-collection"},
	{Path: "/v1/nodes/recovery/collection/receipt", Body: `{"operation_id":"{id}"}`, Resource: "reboot-collection"},
	// Checkpoints (checkpoints.go).
	{Path: "/v1/nodes/checkpoints/next", Body: authzEmpty},
	{Path: "/v1/nodes/checkpoints/suspend-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/suspend-complete", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "suspend-result"},
	{Path: "/v1/nodes/checkpoints/discovery-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/discovery-complete", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "discovery-result"},
	{Path: "/v1/nodes/checkpoints/discovery-cancellation", Body: `{"checkpoint_id":"{id}","discovery_sha256":"{sha}"}`, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/abort-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/abort-complete", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "abort-result"},
	{Path: "/v1/nodes/checkpoints/collect-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/collect-complete", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "collect-result"},
	{Path: "/v1/nodes/checkpoints/cleanup-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/cleanup-complete", Body: `{receipt}`, Resource: "checkpoint-cleanup", Receipt: "cleanup-result"},
	{Path: "/v1/nodes/checkpoints/resume-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/resume-complete", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "resume-result"},
	{Path: "/v1/nodes/checkpoints/refusal-probe", Body: bodyOp, Resource: "transition-resume"},
	{Path: "/v1/nodes/checkpoints/refusal-observed", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "refusal-result"},
	// CKP-10 S1: the damage probe of the transition's resume, and a damage
	// diagnosis of the resume retirement's resume. The other node is refused
	// at checkpointNode (403, the unknown answer); the victim's own node
	// reaches the record and is refused there (409: not a pre-claim resume,
	// or no pending probe).
	{Path: "/v1/nodes/checkpoints/damage-probe", Body: bodyOp, Resource: "transition-resume"},
	// An ordinary start has an owner but no applied recovery receipt.
	{Path: "/v1/nodes/checkpoints/damage-startup-receipt", Body: `{"operation_id":"{id}","result_sha256":"{sha}"}`, Resource: "start"},
	{Path: "/v1/nodes/checkpoints/damage-recovery-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/checkpoints/damage-recovery-authorize", Body: `{"damage_challenge":"boot:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","checkpoint_id":"{id}","operation_id":"{key}","command_sha256":"{sha}"}`, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/damage-startup-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/checkpoints/damage-startup", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "damage-startup"},
	{Path: "/v1/nodes/checkpoints/damage-observed", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "damage-observation"},
	// CKP-10 S2: the damage fence queue of the node, the fence grant of the
	// victim's checkpoint and a fence receipt of the resume retirement's
	// resume. The other node is refused at checkpointNode (403, the unknown
	// answer); the victim's own node reaches the record and is refused there
	// (no fence was admitted: 409).
	{Path: "/v1/nodes/checkpoints/damage-fence-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/checkpoints/damage-fence-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/damage-fence-complete", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "damage-fence-result"},
	// A valid transition report of the victim transition's own resume
	// attempt (CKP-12 remainder): the victim's node records it (200), the
	// other node is refused at checkpointNode exactly like the same report
	// sent before the fixture seeds the checkpoint (403). The ordinary
	// report takes the same checkpointNode binding first
	// (TestCheckpointResumeFailureCauseRecord covers it on PostgreSQL).
	{Path: "/v1/nodes/checkpoints/resume-failure", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "transition-resume-failure"},
	// CKP-105 follow-up S1: a valid suspend failure report naming the
	// victim's suspending checkpoint. The other node is refused at
	// checkpointNode before any lock (403, the unknown answer); the victim's
	// own node reaches the record and is refused there, because the report
	// does not carry the stored suspend command (409).
	{Path: "/v1/nodes/checkpoints/suspend-failure", Body: `{"version":1,"checkpoint_id":"{id}","operation_id":"{id}","command_sha256":"{sha}","cause":{"version":1,"stage":"snapshot_create","class":"deadline_exceeded"}}`, Resource: "checkpoint"},
	// CKP-105 follow-up S2: the suspend recovery probe and its observation
	// of the victim's checkpoint. The other node is refused at
	// checkpointNode (403, the unknown answer); the victim's own node
	// reaches the record and is refused there: no suspend failure is
	// recorded on the fixture checkpoint (409).
	{Path: "/v1/nodes/checkpoints/suspend-recovery-probe", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/suspend-recovery-observed", Body: `{receipt}`, Resource: "checkpoint", Receipt: "suspend-recovery-observation"},
	// CKP-105 follow-up S4: the suspend abort's grant, receipt and typed
	// refusal for the victim's checkpoint. The other node is refused at
	// checkpointNode (403, the unknown answer); the victim's own node
	// reaches the record and is refused there: the fixture checkpoint has no
	// suspend abort command (409).
	{Path: "/v1/nodes/checkpoints/suspend-abort-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/suspend-abort-complete", Body: `{receipt}`, Resource: "checkpoint", Receipt: "suspend-abort-result"},
	{Path: "/v1/nodes/checkpoints/suspend-abort-refuse", Body: `{"version":1,"checkpoint_id":"{id}","operation_id":"{id}","command_sha256":"{sha}","refusal":"owner_lost"}`, Resource: "checkpoint"},
	// CKP-105 follow-up S5b: the R4 residue disposal of the transition
	// fixture's checkpoint. The other node is refused at checkpointNode (403,
	// the unknown answer); the victim's own node reaches the record and is
	// refused there (409: another command digest, or a checkpoint that is not
	// held for recovery).
	{Path: "/v1/nodes/checkpoints/suspend-residue-next", Body: authzEmpty},
	{Path: "/v1/nodes/checkpoints/suspend-residue-authorize", Body: bodyOp, Resource: "suspend-residue-disposal"},
	{Path: "/v1/nodes/checkpoints/suspend-residue-complete", Body: `{receipt}`, Resource: "suspend-residue-disposal", Receipt: "suspend-residue-disposal-result"},
	{Path: "/v1/nodes/checkpoints/recovery-probe", Body: bodyOp, Resource: "transition-resume"},
	{Path: "/v1/nodes/checkpoints/recovery-observed", Body: `{receipt}`, Resource: "transition-checkpoint", Receipt: "recovery-observation"},
	{Path: "/v1/nodes/checkpoints/transition-preparation-accept", Body: `{"preparation_id":"{id}","evidence_sha256":"{sha}"}`, Resource: "transition-preparation"},
	// Cold recovery (checkpoint_cold.go).
	{Path: "/v1/nodes/checkpoints/cold-next", Body: authzEmpty, Reach: reachIdle},
	{Path: "/v1/nodes/checkpoints/cold-authorize", Body: bodyOp, Resource: "cold"},
	{Path: "/v1/nodes/checkpoints/cold-complete", Body: `{receipt}`, Resource: "cold", Receipt: "cold-result"},
	{Path: "/v1/nodes/checkpoints/cold-disposal-authorize", Body: bodyOp, Resource: "cold"},
	{Path: "/v1/nodes/checkpoints/cold-disposal-complete", Body: `{receipt}`, Resource: "cold", Receipt: "cold-disposal-result"},
	{Path: "/v1/nodes/checkpoints/cold-launch-recovery-authorize", Body: bodyOp, Resource: "cold"},
	{Path: "/v1/nodes/checkpoints/cold-launch-recovery-complete", Body: `{receipt}`, Resource: "cold", Receipt: "cold-launch-recovery-result"},
	{Path: "/v1/nodes/checkpoints/cold-contained-recovery-authorize", Body: bodyOp, Resource: "cold"},
	{Path: "/v1/nodes/checkpoints/cold-contained-recovery-complete", Body: `{receipt}`, Resource: "cold", Receipt: "cold-contained-recovery-result"},
	// Resume disposal and retirement.
	{Path: "/v1/nodes/checkpoints/resume-disposal-next", Body: authzEmpty},
	{Path: "/v1/nodes/checkpoints/resume-disposal-prepare-authorize", Body: bodyOp, Resource: "resume-disposal"},
	{Path: "/v1/nodes/checkpoints/resume-disposal-authorize", Body: `{receipt}`, Resource: "resume-disposal", Receipt: "resume-disposal-execution"},
	{Path: "/v1/nodes/checkpoints/resume-disposal-complete", Body: `{receipt}`, Resource: "resume-disposal", Receipt: "resume-disposal-result"},
	{Path: "/v1/nodes/checkpoints/resume-retirement-prepare-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/resume-retirement-authorize", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "resume-retirement-execution"},
	{Path: "/v1/nodes/checkpoints/resume-retirement-complete", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "resume-retirement-result"},
	{Path: "/v1/nodes/checkpoints/resume-retirement-refuse", Body: `{receipt}`, Resource: "resume-retirement", Receipt: "resume-retirement-refusal"},
	// Ordinary resume cleanup, disposal, recovery and their repairs.
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-next", Body: bodyOp, Resource: "ordinary-cleanup"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize", Body: bodyOp, Resource: "ordinary-cleanup"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize", Body: `{receipt}`, Resource: "ordinary-cleanup", Receipt: "ordinary-cleanup-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete", Body: `{receipt}`, Resource: "ordinary-cleanup", Receipt: "ordinary-cleanup-result"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next", Body: bodyOp, Resource: "ordinary-cleanup-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize", Body: bodyOp, Resource: "ordinary-cleanup-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize", Body: `{receipt}`, Resource: "ordinary-cleanup-repair", Receipt: "ordinary-cleanup-repair-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-next", Body: bodyOp, Resource: "ordinary-disposal"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize", Body: bodyOp, Resource: "ordinary-disposal"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize", Body: `{receipt}`, Resource: "ordinary-disposal", Receipt: "ordinary-disposal-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-complete", Body: `{receipt}`, Resource: "ordinary-disposal", Receipt: "ordinary-disposal-result"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next", Body: bodyOp, Resource: "ordinary-disposal-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize", Body: bodyOp, Resource: "ordinary-disposal-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize", Body: `{receipt}`, Resource: "ordinary-disposal-repair", Receipt: "ordinary-disposal-repair-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-next", Body: bodyOp, Resource: "ordinary-recovery"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize", Body: bodyOp, Resource: "ordinary-recovery"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize", Body: `{receipt}`, Resource: "ordinary-recovery", Receipt: "ordinary-recovery-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-complete", Body: `{receipt}`, Resource: "ordinary-recovery", Receipt: "ordinary-recovery-result"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next", Body: `{"repair_id":"{id}","command_sha256":"{sha}"}`, Resource: "ordinary-recovery-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize", Body: `{"repair_id":"{id}","command_sha256":"{sha}"}`, Resource: "ordinary-recovery-repair"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize", Body: `{receipt}`, Resource: "ordinary-recovery-repair", Receipt: "ordinary-recovery-repair-execution"},
	{Path: "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete", Body: `{receipt}`, Resource: "ordinary-recovery-repair", Receipt: "ordinary-recovery-repair-result"},
	// Installed transitions (checkpoint_transition_*.go).
	{Path: "/v1/nodes/checkpoints/transition-resume-select", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/transition-resume-prepare-authorize", Body: bodyCheckpoint, Resource: "checkpoint"},
	{Path: "/v1/nodes/checkpoints/transition-resume-authorization-lookup", Body: `{receipt}`, Resource: "transition-resume", Receipt: "transition-resume-execution"},
	{Path: "/v1/nodes/checkpoints/transition-resume-authorize", Body: `{receipt}`, Resource: "transition-resume", Receipt: "transition-resume-execution"},
	{Path: "/v1/nodes/checkpoints/transition-resume-complete", Body: `{receipt}`, Resource: "transition-resume", Receipt: "transition-resume-result"},
	{Path: "/v1/nodes/checkpoints/transition-terminal-prepare-authorize", Body: bodyOp, Resource: "transition-terminal"},
	{Path: "/v1/nodes/checkpoints/transition-terminal-authorize", Body: `{receipt}`, Resource: "transition-terminal", Receipt: "transition-terminal-execution"},
	{Path: "/v1/nodes/checkpoints/transition-terminal-complete", Body: `{receipt}`, Resource: "transition-terminal", Receipt: "transition-terminal-result"},
	{Path: "/v1/nodes/checkpoints/transition-disposal-prepare-authorize", Body: bodyOp, Resource: "transition-disposal"},
	{Path: "/v1/nodes/checkpoints/transition-disposal-authorize", Body: `{receipt}`, Resource: "transition-disposal", Receipt: "transition-disposal-execution"},
	{Path: "/v1/nodes/checkpoints/transition-disposal-complete", Body: `{receipt}`, Resource: "transition-disposal", Receipt: "transition-disposal-result"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-prepare-authorize", Body: bodyOp, Resource: "transition-ambiguous"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-authorize", Body: `{receipt}`, Resource: "transition-ambiguous", Receipt: "transition-ambiguous-execution"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-complete", Body: `{receipt}`, Resource: "transition-ambiguous", Receipt: "transition-ambiguous-result"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-disposal-prepare-authorize", Body: bodyOp, Resource: "transition-ambiguous-disposal"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-disposal-authorize", Body: `{receipt}`, Resource: "transition-ambiguous-disposal", Receipt: "transition-ambiguous-disposal-execution"},
	{Path: "/v1/nodes/checkpoints/transition-ambiguous-disposal-complete", Body: `{receipt}`, Resource: "transition-ambiguous-disposal", Receipt: "transition-ambiguous-disposal-result"},
	{Path: "/v1/nodes/checkpoints/transition-predecessor-disposal-prepare-authorize", Body: bodyOp, Resource: "transition-predecessor-disposal"},
	{Path: "/v1/nodes/checkpoints/transition-predecessor-disposal-authorize", Body: `{receipt}`, Resource: "transition-predecessor-disposal", Receipt: "transition-predecessor-disposal-execution"},
	{Path: "/v1/nodes/checkpoints/transition-predecessor-disposal-complete", Body: `{receipt}`, Resource: "transition-predecessor-disposal", Receipt: "transition-predecessor-disposal-result"},
	{Path: "/v1/nodes/checkpoints/transition-cleanup-authorize", Body: bodyOp, Resource: "transition-cleanup"},
	{Path: "/v1/nodes/checkpoints/transition-cleanup-complete", Body: `{receipt}`, Resource: "transition-cleanup", Receipt: "transition-cleanup-result"},
	{Path: "/v1/nodes/checkpoints/transition-collect-authorize", Body: bodyOp, Resource: "transition-collect"},
	{Path: "/v1/nodes/checkpoints/transition-collect-complete", Body: `{receipt}`, Resource: "transition-collect", Receipt: "transition-collect-result"},
	{Path: "/v1/nodes/checkpoints/transition-ownership-observation-authorize", Body: `{"challenge_id":"{id}","request_sha256":"{sha}"}`, Resource: "transition-observation"},
	{Path: "/v1/nodes/checkpoints/transition-ownership-observation-complete", Body: `{receipt}`, Resource: "transition-observation", Receipt: "transition-observation-result"},
}

func authzNodeRouteByPath() map[string]authzNodeRoute {
	out := make(map[string]authzNodeRoute, len(authzNodeRoutes))
	for _, r := range authzNodeRoutes {
		out[r.Path] = r
	}
	return out
}

// TestAuthzNodeMatrixCoversEveryNodeRoute fails when a node route literal of
// the dispatcher has no cross-node row, or a row names a route that no
// longer exists (SEC-05).
func TestAuthzNodeMatrixCoversEveryNodeRoute(t *testing.T) {
	rows := map[string]authzNodeRoute{}
	reasons := map[string]bool{}
	for _, r := range authzNodeReachReasons {
		reasons[r] = true
	}
	for _, r := range authzNodeRoutes {
		if _, dup := rows[r.Path]; dup {
			t.Fatalf("duplicate cross-node row %s", r.Path)
		}
		rows[r.Path] = r
		_, socket := authzNodeSockets[r.Path]
		switch {
		case !authzIsNodePath(r.Path):
			t.Errorf("%s is not a node route", r.Path)
		case socket != (r.Body == ""):
			t.Errorf("%s: only WebSocket rows have no body", r.Path)
		case socket && (r.Resource != "" || r.Reach != reachSocket):
			t.Errorf("%s: a WebSocket row names no resource and reach %q", r.Path, reachSocket)
		case authzNodeRedeemPaths[r.Path] != (r.Reach == reachToken):
			t.Errorf("%s: exactly the redeem routes are token rows", r.Path)
		case r.Reach != "" && !reasons[r.Reach]:
			t.Errorf("%s: unknown reach reason %q", r.Path, r.Reach)
		case r.Resource != "" && authzNodeResources[r.Resource] == "":
			t.Errorf("%s: unknown resource %q", r.Path, r.Resource)
		case r.Resource == "" && strings.Contains(r.Body, "{id}"):
			t.Errorf("%s: body names {id} but the row names no resource", r.Path)
		case r.NotFound != "" && (r.Resource == "" || !strings.HasPrefix(r.NotFound, "200 ")):
			t.Errorf("%s: a NotFound answer is a 200 of a resource row", r.Path)
		case (r.Reach == reachIdle || r.Reach == reachOwnState) && r.Resource != "":
			t.Errorf("%s: idle and own-state rows are certificate-scoped", r.Path)
		case (r.Receipt != "") != (r.Body == "{receipt}"):
			t.Errorf("%s: exactly the receipt rows have the body {receipt}", r.Path)
		case r.Receipt != "" && (authzNodeReceipts[r.Receipt] == "" || r.Resource == "" || r.Reach != ""):
			t.Errorf("%s: a receipt row names a known receipt and a seeded resource, and is reached", r.Path)
		}
		if r.Body != "" {
			probe := strings.NewReplacer("{id}", hex32a, "{sha}", hex64a, "{key}", hex32a, "{seq}", "2", "{gen}", hex64a, "{observation}", "{}", "{stop}", "{}", "{receipt}", "{}").Replace(r.Body)
			if !json.Valid([]byte(probe)) {
				t.Errorf("%s: body is not JSON after substitution: %s", r.Path, probe)
			}
		}
	}
	used := map[string]bool{}
	for _, r := range authzNodeRoutes {
		used["resource "+r.Resource], used["receipt "+r.Receipt], used["reach "+r.Reach] = true, true, true
	}
	for name := range authzNodeResources {
		if !used["resource "+name] {
			t.Errorf("resource %q names no row; drop it", name)
		}
	}
	for name := range authzNodeReceipts {
		if !used["receipt "+name] {
			t.Errorf("receipt %q names no row; drop it", name)
		}
	}
	for _, reason := range authzNodeReachReasons {
		if !used["reach "+reason] {
			t.Errorf("reach reason %q names no row; drop it (SEC-63)", reason)
		}
	}
	for _, p := range authzNodePaths(t) {
		if _, ok := rows[p]; !ok {
			t.Errorf("node route %s has no cross-node row in authzNodeRoutes; add one (SEC-05)", p)
		}
		delete(rows, p)
	}
	for p := range rows {
		t.Errorf("cross-node row %s names no dispatcher node route", p)
	}
	for p := range authzNodeSockets {
		if r, ok := authzNodeRouteByPath()[p]; !ok || r.Body != "" {
			t.Errorf("socket %s has no socket row", p)
		}
	}
}
