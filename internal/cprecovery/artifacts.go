package cprecovery

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/ccycv/agents-cloud/internal/snapshotexport"
	"github.com/ccycv/agents-cloud/internal/snapshotpublication"
	"github.com/jackc/pgx/v5"
)

// ArtifactReference is one remotely durable publication that the restored
// metadata may use for restore. The pinned manifest digest comes from the
// node-reported verified result recorded by the source control plane.
type ArtifactReference struct {
	PublicationID       string                    `json:"publication_id"`
	ProjectID           string                    `json:"project_id"`
	SnapshotID          string                    `json:"snapshot_id"`
	State               string                    `json:"state"`
	BackendID           string                    `json:"backend_id"`
	BackendConfigSHA256 string                    `json:"backend_config_sha256"`
	BackendScope        string                    `json:"backend_scope"`
	ManifestVersion     int                       `json:"manifest_version"`
	ManifestFormat      string                    `json:"manifest_format"`
	ManifestSHA256      string                    `json:"manifest_sha256"`
	Source              snapshotexport.SourceSpec `json:"source"`
}

// ArtifactSet is the complete artifact manifest of one backup. Excluded
// counts record publications that are not restorable (pending, canceled,
// awaiting remote cleanup, or "tombstoned") so an operator can see they were
// deliberately left out. A live deletion tombstone fences restore admission and
// its remote objects may be collected after the backup (or already be partly
// collected), so it is never a required artifact: verifying it could fail a
// correct restore. Revoking such a tombstone on a restored installation does
// not re-verify it; restore import still checks every digest.
type ArtifactSet struct {
	Version    int                 `json:"version"`
	References []ArtifactReference `json:"references"`
	Excluded   map[string]int      `json:"excluded_by_state"`
}

var (
	hex64          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	publicationID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	backendPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

const maxArtifactReferences = 100000

// CollectArtifacts reads the artifact manifest from one application schema in
// the caller's (normally repeatable-read, read-only) transaction.
func CollectArtifacts(ctx context.Context, tx *sql.Tx, schema string) (ArtifactSet, error) {
	return collectArtifacts(ctx, tx, schema)
}

func collectArtifacts(ctx context.Context, tx *sql.Tx, schema string) (ArtifactSet, error) {
	set := ArtifactSet{Version: 1, References: []ArtifactReference{}, Excluded: map[string]int{}}
	q := func(t string) string { return pgx.Identifier{schema, t}.Sanitize() }
	rows, err := tx.QueryContext(ctx, `SELECT p.id,p.project_id,p.snapshot_id,p.state,p.backend_id,p.backend_config_sha256,p.backend_scope,p.manifest_version,p.manifest_format,p.source_spec::text,coalesce(d.result->>'manifest_sha256','')
 FROM `+q("snapshot_publications")+` p JOIN `+q("snapshot_publication_dispatch")+` d ON d.publication_id=p.id
 WHERE p.state IN ('verified','released') AND d.result IS NOT NULL
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_reservations")+` r WHERE r.publication_id=p.id AND r.remote_released_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_cancellations")+` c WHERE c.publication_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL)
 ORDER BY p.id`)
	if err != nil {
		return set, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ArtifactReference
		var source string
		if err = rows.Scan(&r.PublicationID, &r.ProjectID, &r.SnapshotID, &r.State, &r.BackendID, &r.BackendConfigSHA256, &r.BackendScope, &r.ManifestVersion, &r.ManifestFormat, &source, &r.ManifestSHA256); err != nil {
			return set, err
		}
		d := json.NewDecoder(bytes.NewReader([]byte(source)))
		d.DisallowUnknownFields()
		if err = d.Decode(&r.Source); err != nil {
			return set, errors.New("publication source binding is malformed")
		}
		if err = r.validate(); err != nil {
			return set, err
		}
		set.References = append(set.References, r)
		if len(set.References) > maxArtifactReferences {
			return set, errors.New("artifact reference count exceeds bound")
		}
	}
	if err = rows.Err(); err != nil {
		return set, err
	}
	rows.Close()
	states, err := tx.QueryContext(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL) THEN 'tombstoned' ELSE p.state END AS excluded,count(*) FROM `+q("snapshot_publications")+` p WHERE NOT (p.state IN ('verified','released')
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_dispatch")+` d WHERE d.publication_id=p.id AND d.result IS NOT NULL)
 AND EXISTS(SELECT 1 FROM `+q("snapshot_publication_reservations")+` r WHERE r.publication_id=p.id AND r.remote_released_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_cancellations")+` c WHERE c.publication_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM `+q("snapshot_publication_tombstones")+` t WHERE t.publication_id=p.id AND t.revoked_at IS NULL)) GROUP BY excluded`)
	if err != nil {
		return set, err
	}
	defer states.Close()
	for states.Next() {
		var state string
		var n int
		if err = states.Scan(&state, &n); err != nil {
			return set, err
		}
		set.Excluded[state] = n
	}
	return set, states.Err()
}

func (r ArtifactReference) validate() error {
	if !publicationID.MatchString(r.PublicationID) || !hex64.MatchString(r.ManifestSHA256) || !backendPattern.MatchString(r.BackendID) || !hex64.MatchString(r.BackendConfigSHA256) || (r.State != "verified" && r.State != "released") || (r.BackendScope != "local" && r.BackendScope != "independent_unqualified") {
		return errors.New("artifact reference identity is malformed")
	}
	if r.Source.Validate() != nil || r.Source.ProjectID != r.ProjectID || r.Source.SnapshotID != r.SnapshotID {
		return errors.New("artifact reference source binding is malformed")
	}
	switch {
	case r.ManifestVersion == snapshotexport.Version && r.ManifestFormat == "raw-zero-v1":
	case r.ManifestVersion == snapshotexport.VersionV2 && r.ManifestFormat == "raw-zero-gzip-v2":
	default:
		return errors.New("artifact reference manifest format is unsupported")
	}
	return nil
}

func (s ArtifactSet) validate() error {
	if s.Version != 1 || s.References == nil || len(s.References) > maxArtifactReferences {
		return errors.New("artifact manifest is malformed")
	}
	seen := map[string]bool{}
	for _, r := range s.References {
		if err := r.validate(); err != nil {
			return err
		}
		if seen[r.PublicationID] {
			return errors.New("artifact manifest repeats a publication")
		}
		seen[r.PublicationID] = true
	}
	return nil
}

// BackendKey binds verification to the exact backend identity recorded at
// publication time; a different bucket, prefix or endpoint has another digest.
type BackendKey struct{ ID, ConfigSHA256 string }

// ArtifactVerification is a sanitized summary; it never includes object keys,
// credentials or tenant payload.
type ArtifactVerification struct {
	References int            `json:"references"`
	Verified   int            `json:"verified"`
	LogicalMiB int64          `json:"logical_mib"`
	Failures   []ArtifactFail `json:"failures,omitempty"`
	Millis     int64          `json:"duration_ms"`
}
type ArtifactFail struct {
	PublicationID string `json:"publication_id"`
	Reason        string `json:"reason"`
}

type discard struct{}

func (discard) WriteAt(b []byte, _ int64) (int, error) { return len(b), nil }

// VerifyArtifacts fully re-reads every referenced canonical manifest and every
// chunk, checks the manifest against the pinned control-plane digest and both
// complete logical disk hashes. Missing backends, objects or digest mismatch
// are recorded as failures; the caller refuses unless Failures is empty.
func VerifyArtifacts(ctx context.Context, set ArtifactSet, backends map[BackendKey]snapshotpublication.Backend) (ArtifactVerification, error) {
	started := time.Now()
	out := ArtifactVerification{References: len(set.References)}
	if err := set.validate(); err != nil {
		return out, err
	}
	engines := map[BackendKey]*snapshotpublication.Engine{}
	for k, b := range backends {
		e, err := snapshotpublication.New(b)
		if err != nil {
			return out, err
		}
		engines[k] = e
	}
	for _, r := range set.References {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		engine := engines[BackendKey{r.BackendID, r.BackendConfigSHA256}]
		if engine == nil {
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "backend identity not supplied"})
			continue
		}
		_, err := engine.RestoreVersionedPinnedToScratch(ctx, r.Source, r.PublicationID, r.ManifestVersion, r.ManifestSHA256, discard{}, discard{})
		switch {
		case err == nil:
			out.Verified++
			out.LogicalMiB += (r.Source.Root.Bytes + r.Source.Data.Bytes) >> 20
		case errors.Is(err, snapshotpublication.ErrNotFound):
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "manifest or chunk missing"})
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return out, err
		default:
			out.Failures = append(out.Failures, ArtifactFail{r.PublicationID, "manifest, chunk or disk digest mismatch or unavailable"})
		}
	}
	out.Millis = time.Since(started).Milliseconds()
	return out, nil
}
