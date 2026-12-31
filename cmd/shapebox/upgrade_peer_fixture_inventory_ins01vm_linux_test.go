//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Counts cover the whole disposable database, including terminal and retired
// records which the maintenance plan deliberately omits.
type ins01FixtureCounts struct {
	Machines            int64 `json:"machines"`
	Checkpoints         int64 `json:"machine_checkpoints"`
	MachineReservations int64 `json:"machine_reservations"`
	CheckpointHolds     int64 `json:"machine_checkpoint_reservations"`
	SnapshotHolds       int64 `json:"snapshot_reservations"`
	PublicationHolds    int64 `json:"snapshot_publication_reservations"`
	PreviewHolds        int64 `json:"preview_customer_reservations"`
}

type ins01FixtureSnapshot struct {
	Version       int                                      `json:"version"`
	Phase         string                                   `json:"phase"`
	At            time.Time                                `json:"observed_at"`
	Install       string                                   `json:"install_sha256"`
	IssuerKey     string                                   `json:"issuer_key_id"`
	Head          string                                   `json:"issuer_head_sha256"`
	EntryBytes    int                                      `json:"issuer_entry_bytes"`
	Authorization string                                   `json:"authorization_sha256"`
	Nodes         int64                                    `json:"nodes"`
	Counts        ins01FixtureCounts                       `json:"counts"`
	Node          string                                   `json:"node_id"`
	Pool          string                                   `json:"pool"`
	State         string                                   `json:"inventory_state"`
	Certificate   string                                   `json:"certificate_sha256"`
	Expires       time.Time                                `json:"certificate_expires"`
	Sequence      int64                                    `json:"last_sequence"`
	Heartbeat     time.Time                                `json:"last_heartbeat"`
	Generation    string                                   `json:"reported_generation_sha256"`
	Invocation    string                                   `json:"service_invocation_id,omitempty"`
	Epoch         int64                                    `json:"qualification_epoch"`
	Qualification string                                   `json:"qualification_receipt_sha256"`
	Accepted      time.Time                                `json:"qualification_accepted_at"`
	ValidUntil    time.Time                                `json:"qualification_valid_until"`
	Smoke         bool                                     `json:"linux_smoke_current"`
	Policy        bool                                     `json:"artifact_policy_approved"`
	Scope         string                                   `json:"readiness_scope"`
	VCPUs         int64                                    `json:"vcpus"`
	Memory        int64                                    `json:"memory_mib"`
	Disk          int64                                    `json:"disk_mib"`
	Transition    machines.NodeMaintenanceTransitionRecord `json:"last_maintenance_transition"`
}

// One statement in one short read-only transaction. Bind every phase to
// the reviewed node and enrolled leaf. The launcher owns the DB handle,
// never the detached audit reader. Read no bearer or profile data.
const ins01FixtureSQL = `WITH seen AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT seen.at,count(*) OVER (),(SELECT count(*) FROM nodes),
 encode(h.key_id,'hex'),encode(h.head_sha256,'hex'),h.canonical_bytes,encode(u.envelope_sha256,'hex'),
 (SELECT count(*) FROM machines),(SELECT count(*) FROM machine_checkpoints),
 (SELECT count(*) FROM machine_reservations),(SELECT count(*) FROM machine_checkpoint_reservations),
 (SELECT count(*) FROM snapshot_reservations),(SELECT count(*) FROM snapshot_publication_reservations),
 (SELECT count(*) FROM preview_customer_reservations),
 i.id,i.pool,i.state,encode(c.fingerprint,'hex'),i.cert_not_after,i.last_sequence,i.last_heartbeat_at,
 n.reported_generation,COALESCE(n.capabilities->>'service_invocation_id',''),
 n.qualification_epoch,q.receipt_sha256,q.accepted_at,q.valid_until,
 i.linux_smoke_current,i.artifact_policy_approved,i.readiness_scope,d.vcpus,d.memory_mib,d.disk_mib,
 t.sequence,t.from_mode,t.to_mode,t.source,t.actor_id,t.created_at
 FROM nodes n CROSS JOIN seen
 JOIN node_inventory i ON i.id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id AND h.install_receipt_sha256=decode($5,'hex') AND h.sequence=1
 JOIN node_service_upgrades u ON u.node_id=n.id AND u.install_receipt_sha256=h.install_receipt_sha256
 AND u.sequence=h.sequence AND u.generation_sha256=decode($6,'hex') AND u.manifest_sha256=decode($7,'hex')
 AND u.admin_id=$8 AND h.canonical_bytes=octet_length(u.canonical_entry) AND h.head_sha256=sha256(u.canonical_entry)
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_qualifications q ON q.node_id=n.id AND q.id=n.qualification_id AND q.epoch=n.qualification_epoch
 JOIN LATERAL (SELECT sequence,from_mode,to_mode,source,actor_id,created_at
   FROM node_maintenance_transitions WHERE node_id=n.id ORDER BY sequence DESC LIMIT 1) t ON true
 WHERE current_database()='sbins' AND session_user='root' AND current_user=session_user
 AND current_schema()::text=$1 AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='on'
 AND n.id=$2 AND n.revoked_at IS NULL AND n.state='Validating' AND n.upgrade_heartbeat IS NULL
 AND c.fingerprint=$3 AND c.status='active' AND c.serial=n.cert_serial AND c.not_after=n.cert_not_after
 AND c.not_before<=n.last_heartbeat_at AND c.not_after>seen.at
 AND n.reported_generation=$4 AND n.capabilities->>'host_generation_sha256'=$4
 AND NOT (n.capabilities ? 'service_upgrade') AND d.maintenance AND NOT d.drain_only
 AND q.retired_at IS NULL AND q.generation_sha256=n.reported_generation
 AND q.accepted_at BETWEEN q.issued_at AND seen.at AND q.accepted_at<q.expires_at
 AND q.valid_until=n.qualification_valid_until AND q.valid_until>seen.at
 LIMIT 1`

func (q ins01FixtureSnapshot) valid() bool {
	t := q.Transition
	return q.Version == 1 && (q.Phase == "before" || q.Phase == "after") &&
		!q.At.IsZero() && q.Nodes == 1 && q.Counts == (ins01FixtureCounts{}) &&
		ins01ExpectedPin(q.Install) && ins01ExpectedPin(q.IssuerKey) && ins01ExpectedPin(q.Head) &&
		q.EntryBytes > 0 && q.EntryBytes <= 16<<10 && ins01ExpectedPin(q.Authorization) &&
		ins01Actor.MatchString(q.Node) && len(q.Pool) > 0 && len(q.Pool) <= 128 &&
		strings.TrimSpace(q.Pool) == q.Pool && !strings.ContainsAny(q.Pool, "\x00\r\n") &&
		ins01ExpectedPin(q.Certificate) && q.At.Before(q.Expires) && q.Sequence > 0 &&
		!q.Heartbeat.IsZero() && !q.Heartbeat.After(q.At) && q.At.Before(q.Heartbeat.Add(2*time.Minute)) &&
		ins01ExpectedPin(q.Generation) && (q.Invocation == "" || upgradegrant.ValidServiceInvocation(q.Invocation)) &&
		q.Epoch > 0 && ins01ExpectedPin(q.Qualification) && !q.Accepted.IsZero() && !q.Accepted.After(q.At) &&
		q.At.Before(q.ValidUntil) && q.Smoke && q.Policy && q.State == "Ready" && q.Scope == "linux_microvm" &&
		q.VCPUs > 0 && q.Memory > 0 && q.Disk > 0 && t.Sequence > 0 && t.To == machines.NodeModeCordoned &&
		(t.From == "unconfigured" || t.From == machines.NodeModeActive || t.From == machines.NodeModeDraining) &&
		(t.Source == "capacity" || t.Source == "maintenance_mode") && ins01Actor.MatchString(t.ActorID) &&
		!t.At.IsZero() && !t.At.After(q.At)
}

// The first POST must remain independently verified even if a normal
// subsequent heartbeat has already omitted its one-shot invocation field.
func (q ins01FixtureSnapshot) restored(r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow) bool {
	ok, err := first.check(r, nil)
	if !r.Valid() || !ok || err != nil || q.Phase != "after" || q.Install != r.Binding.FromReceiptSHA256 ||
		q.Node != r.Node || q.Certificate != hex.EncodeToString(r.Certificate[:]) || !q.Expires.Equal(r.Expires) ||
		q.Generation != r.Generation || q.Epoch != first.epoch || q.Sequence < r.Sequence || q.Accepted.Before(first.at) ||
		q.Heartbeat.Before(first.heartbeat) || (q.Invocation != "" && q.Invocation != first.invocation) {
		return false
	}
	if q.Sequence == r.Sequence {
		return q.Invocation == first.invocation && q.Heartbeat.Equal(first.heartbeat)
	}
	return q.Invocation == "" && q.Heartbeat.After(first.heartbeat)
}

// Run once immediately before the launcher, and once after successful
// settlement while both reviewed sessions and the guest guard are live.
func (w *ins01RestartWitness) fixtureInventory(ctx context.Context, r *upgradegrant.RollbackHeartbeatRegistration) (json.RawMessage, error) {
	if w == nil || w.peer == nil || w.guard == nil || w.db == nil || w.schema == "" || !ins01HealthActive(ctx) {
		return nil, errINS01Peer
	}
	p, s := w.approval, w.peer
	e := s.enrolled
	if p.Pair != ins01EligibleReview || p.Actor != s.actor || p.Login != s.login || p.Completion != s.completion ||
		p.Node != e.Node || p.Generation != e.Generation || p.Fingerprint != hex.EncodeToString(e.Fingerprint[:]) {
		return nil, errINS01Peer
	}
	q := ins01FixtureSnapshot{Version: 1, Phase: "before", Install: p.Completion}
	generation := p.Generation
	if r == nil {
		if !w.posted.at.IsZero() || s.claimed.Load() || s.custody.Load() != nil {
			return nil, errINS01Peer
		}
	} else {
		h := s.confirmedCustody()
		if !r.Valid() || r.SourceGeneration != p.Generation || h == nil || h.reg != *r || !h.committed.Load() || !s.audited.Load() {
			return nil, errINS01Peer
		}
		q.Phase, generation = "after", r.Generation
	}
	step, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if w.guard.proof(step) != nil || !p.operatorActive(step, w.db) {
		return nil, errINS01Peer
	}
	tx, err := w.db.BeginTx(step, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, errINS01Peer
	}
	defer tx.Rollback()
	var matches int64
	c, t := &q.Counts, &q.Transition
	err = tx.QueryRowContext(step, ins01FixtureSQL, w.schema, p.Node, e.Fingerprint[:], generation,
		p.Completion, p.Generation, ins01TargetManifest, p.Actor).Scan(
		&q.At, &matches, &q.Nodes, &q.IssuerKey, &q.Head, &q.EntryBytes, &q.Authorization,
		&c.Machines, &c.Checkpoints, &c.MachineReservations, &c.CheckpointHolds,
		&c.SnapshotHolds, &c.PublicationHolds, &c.PreviewHolds,
		&q.Node, &q.Pool, &q.State, &q.Certificate, &q.Expires, &q.Sequence, &q.Heartbeat,
		&q.Generation, &q.Invocation, &q.Epoch, &q.Qualification, &q.Accepted, &q.ValidUntil,
		&q.Smoke, &q.Policy, &q.Scope, &q.VCPUs, &q.Memory, &q.Disk,
		&t.Sequence, &t.From, &t.To, &t.Source, &t.ActorID, &t.At)
	if err != nil || matches != 1 || !q.valid() || q.Node != p.Node || q.Certificate != p.Fingerprint || q.Generation != generation ||
		r != nil && !q.restored(*r, w.posted) || tx.Commit() != nil || !p.operatorActive(step, w.db) || w.guard.proof(step) != nil {
		return nil, errINS01Peer
	}
	q.At, q.Expires, q.Heartbeat = q.At.UTC(), q.Expires.UTC(), q.Heartbeat.UTC()
	q.Accepted, q.ValidUntil, t.At = q.Accepted.UTC(), q.ValidUntil.UTC(), t.At.UTC()
	raw, err := json.Marshal(q)
	if err != nil || len(raw) > 4096 || !ins01HealthActive(step) {
		return nil, errINS01Peer
	}
	return raw, nil
}

// Validate each exact Go response independently. The authenticated plan
// GET brackets the run, outside the two read-only SQL transactions.
// Accept transport whitespace only. Require every zero-valued field.
func ins01FixtureDecode(raw []byte, limit int, dst any) bool {
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, dst) != nil {
		return false
	}
	body, err := json.Marshal(dst)
	return err == nil && bytes.Equal(bytes.Trim(raw, " \n\t\r"), body)
}

const ins01FixtureWindow = 15 * time.Second

func ins01BindFixture(sqlRaw, getRaw []byte) (json.RawMessage, error) {
	var q ins01FixtureSnapshot
	var plan machines.NodeMaintenancePlan
	if !ins01FixtureDecode(sqlRaw, 4096, &q) || !q.valid() || !ins01FixtureDecode(getRaw, 16384, &plan) {
		return nil, errINS01Peer
	}
	age := q.At.Sub(plan.GeneratedAt)
	if q.Phase == "after" {
		age = plan.GeneratedAt.Sub(q.At)
	}
	t := plan.LastMaintenanceTransition
	if age < 0 || age > ins01FixtureWindow || plan.GeneratedAt.Before(q.Accepted) || !plan.GeneratedAt.Before(q.ValidUntil) ||
		!plan.GeneratedAt.Before(q.Expires) || plan.GeneratedAt.Before(q.Heartbeat) || !plan.GeneratedAt.Before(q.Heartbeat.Add(2*time.Minute)) ||
		plan.NodeID != q.Node || plan.Pool != q.Pool || plan.InventoryState != q.State || plan.ReportedGenerationSHA256 != q.Generation ||
		!plan.HeartbeatCurrent || plan.LastHeartbeat == nil || !plan.LastHeartbeat.Equal(q.Heartbeat) ||
		!plan.Cordoned || plan.MaintenanceMode != machines.NodeModeCordoned || t == nil || *t != q.Transition || t.At.After(plan.GeneratedAt) ||
		!plan.RuntimeDrained || plan.RetainedDisks != 0 || plan.Machines == nil || len(plan.Machines) != 0 ||
		!plan.Upgrade.Allowed || plan.Upgrade.Blockers == nil || len(plan.Upgrade.Blockers) != 0 ||
		plan.Upgrade.Reasons == nil || len(plan.Upgrade.Reasons) != 0 ||
		plan.HostStack != nil && (plan.HostStack.AffectedMachines == nil || len(plan.HostStack.AffectedMachines) != 0) {
		return nil, errINS01Peer
	}
	// Hash the returned bytes exactly. Retain the raw source reports privately.
	return json.Marshal(struct {
		Snapshot ins01FixtureSnapshot         `json:"snapshot"`
		Plan     machines.NodeMaintenancePlan `json:"maintenance_plan"`
	}{q, plan})
}

// Preserve independent phase evidence. An inventory predating the fault
// and one after restoration must describe the same installation and node.
func ins01FixturePair(before, after []byte, r upgradegrant.RollbackHeartbeatRegistration) bool {
	var a, b ins01FixtureSnapshot
	return r.Valid() && ins01FixtureDecode(before, 4096, &a) && ins01FixtureDecode(after, 4096, &b) &&
		a.valid() && b.valid() && a.Phase == "before" && b.Phase == "after" &&
		a.Install == r.Binding.FromReceiptSHA256 && b.Install == a.Install && a.Node == r.Node && b.Node == a.Node &&
		a.Head == r.IssuerHeadSHA256 && b.Head == a.Head && a.IssuerKey == b.IssuerKey && a.EntryBytes == b.EntryBytes &&
		a.Authorization == r.Binding.AuthorizationSHA256 && b.Authorization == a.Authorization &&
		a.Certificate == hex.EncodeToString(r.Certificate[:]) && b.Certificate == a.Certificate &&
		a.Expires.Equal(r.Expires) && b.Expires.Equal(a.Expires) && a.Generation == r.SourceGeneration && b.Generation == r.Generation &&
		a.At.Before(r.Intent) && !b.Heartbeat.Before(r.RollbackIntent) && !b.Accepted.Before(r.RollbackIntent) &&
		a.Sequence < r.Sequence && b.Sequence >= r.Sequence && b.Epoch > a.Epoch && a.Qualification != b.Qualification &&
		a.Pool == b.Pool && a.Transition == b.Transition && a.VCPUs == b.VCPUs && a.Memory == b.Memory && a.Disk == b.Disk
}

// The first POST is the independently observed restart. A subsequent
// ordinary heartbeat cannot supply its service invocation or acceptance
// time. The after inventory must also postdate the proven receipt.
func (q ins01FixtureSnapshot) confirmed(r upgradegrant.RollbackHeartbeatRegistration, first ins01RestartRow, c upgradegrant.RollbackHeartbeatConfirmation, verified time.Time) bool {
	return q.valid() && q.restored(r, first) && c.Matches(r, first.invocation) &&
		c.AcceptedAt.Equal(first.heartbeat) && !verified.IsZero() &&
		!verified.Before(first.heartbeat) && !q.At.Before(verified)
}
