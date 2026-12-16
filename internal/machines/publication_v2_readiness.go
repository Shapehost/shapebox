package machines

import (
	"context"
	"database/sql"
	"errors"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// publicationV2SourcePins must come from an independent review of the proposed
// rollout. The helper and publication worker use the same node executable.
type publicationV2SourcePins struct {
	NodeID           string
	GenerationSHA256 string
	ExecutableSHA256 string
	PolicySHA256     string
	Format           hostruntime.PublicationFormat
}

// checkPublicationV2Source compares enrolled evidence in one read-only snapshot.
// It neither measures the encoder's memory use nor grants or reserves work.
// Future admission would need to revalidate under the normal placement locks.
func (s *Store) checkPublicationV2Source(ctx context.Context, p publicationV2SourcePins) error {
	if !text(p.NodeID, 128) || !p.Format.Valid() || !commandHash.MatchString(p.GenerationSHA256) ||
		!commandHash.MatchString(p.ExecutableSHA256) || !commandHash.MatchString(p.PolicySHA256) {
		return ErrNoCapacity
	}
	var raw []byte
	c := Capacity{ResourcePolicySHA256: &p.PolicySHA256}
	err := s.db.QueryRowContext(ctx, `SELECT c.vcpus,c.memory_mib,c.disk_mib,q.receipt->'host_generation'
 FROM nodes n
 JOIN node_inventory v ON v.id=n.id
 JOIN node_qualifications q ON q.id=n.qualification_id
 JOIN node_capacities c ON c.node_id=n.id
 WHERE n.id=$1 AND n.reported_generation=$2
 AND v.state='Ready' AND v.readiness_scope='linux_microvm'
 AND q.accepted_at IS NOT NULL AND q.valid_until>clock_timestamp()
 AND q.receipt->'host_generation'->>'helper_sha256'=$3
 AND q.receipt->'host_generation'->'resource_envelope'->>'node_executable_sha256'=$3
 AND c.resource_policy_sha256=$4 AND (NOT c.maintenance OR c.drain_only)
 AND octet_length((q.receipt->'host_generation')::text)<=65536`,
		p.NodeID, p.GenerationSHA256, p.ExecutableSHA256, p.PolicySHA256).Scan(&c.VCPUs, &c.MemoryMiB, &c.DiskMiB, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoCapacity
	}
	if err != nil {
		return err
	}
	return validateResourceCapacity(c, raw, p.GenerationSHA256, true)
}
