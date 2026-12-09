package main

import (
	"context"
	"database/sql"
	"errors"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Startup refusals of the node CA rotation state (OPS-05 K2b,
// docs/design/authority-key-rotation.md §2.5 "The CP side"). They name the
// slot only; the operator compares identities with shapebox user
// node-ca-rotation status.
var (
	errRetiredActiveNodeCA     = errors.New("node CA configuration names a retired node CA as the active CA (node_ca_cert_file); a retired CA is never loaded again")
	errRetiredVerifyOnlyNodeCA = errors.New("node CA configuration names a retired node CA as verify-only (node_ca_verify_cert_files); a retired CA is never loaded again")
	errNodeCARotationState     = errors.New("node CA rotation state cannot be read")
)

// nodeCARotationStartup reads the identities of the loaded trust set and
// refuses to start when any of them, active or verify-only, has a key the
// rotation state records as retired. Retirement compares the SPKI identity,
// so a retired CA re-signed with the same key is refused as well. It returns
// the trust set for the rotation commands and the current phase for the
// rotation-stage metric. In staged and cut_over it also refuses an active CA
// the phase does not allow (enrollment.CheckNodeCARotationConfiguration).
func nodeCARotationStartup(ctx context.Context, db *sql.DB, trust *nodepki.TrustSet) (enrollment.NodeCATrust, string, error) {
	active, verify, err := trust.Identities()
	if err != nil {
		return enrollment.NodeCATrust{}, "", errors.New("invalid node issuer")
	}
	retired, err := enrollment.RetiredNodeCAKeys(ctx, db, append([]nodepki.CAIdentity{active}, verify...))
	if err != nil {
		return enrollment.NodeCATrust{}, "", errNodeCARotationState
	}
	for _, r := range retired {
		if r == active {
			return enrollment.NodeCATrust{}, "", errRetiredActiveNodeCA
		}
	}
	if len(retired) > 0 {
		return enrollment.NodeCATrust{}, "", errRetiredVerifyOnlyNodeCA
	}
	phase, err := enrollment.NodeCARotationPhase(ctx, db)
	if err != nil {
		return enrollment.NodeCATrust{}, "", errNodeCARotationState
	}
	// OPS-05 K3: a staged rotation keeps its source CA active until the
	// cut-over is recorded; after it the active CA is the source or the
	// successor (design §2.7).
	if err = enrollment.CheckNodeCARotationConfiguration(ctx, db, active); err != nil {
		if errors.Is(err, enrollment.ErrNodeCACutoverNotRecorded) || errors.Is(err, enrollment.ErrNodeCANotInRotation) {
			return enrollment.NodeCATrust{}, "", err
		}
		return enrollment.NodeCATrust{}, "", errNodeCARotationState
	}
	return enrollment.NodeCATrust{Active: active, VerifyOnly: verify}, phase, nil
}
