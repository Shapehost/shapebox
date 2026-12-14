// Package upgradegrant defines the wire format shared by the control plane
// and node upgrade verifier. Decoding these values does not confer authority.
package upgradegrant

import (
	"time"

	"github.com/shapehost/shapebox/internal/runtimeartifacts"
)

// Domain separates upgrade authorizations from execution grants.
const Domain = "linux_node_service_upgrade/v1\x00"

// Envelope is the exact JSON value pinned by the node's plan and journal.
// Signature is unpadded base64url over a signature of Domain followed by
// the canonical JSON payload.
type Envelope struct {
	Payload   Payload `json:"payload"`
	Signature string  `json:"signature"`
}

// Payload is the v1 class (ii) authorization. Field order, JSON names and
// the representation of zero values are part of the signed wire format.
type Payload struct {
	Version          int                               `json:"version"`
	ID               string                            `json:"id"`
	KeyID            string                            `json:"key_id"`
	Class            string                            `json:"class"`
	NodeID           string                            `json:"node_id"`
	GenerationSHA256 string                            `json:"generation_sha256"`
	ManifestSHA256   string                            `json:"manifest_sha256"`
	PolicyID         string                            `json:"policy_id"`
	Artifacts        runtimeartifacts.RuntimeArtifacts `json:"artifacts"`
	MaintenanceMode  string                            `json:"maintenance_mode"`
	UpgradeAllowed   bool                              `json:"upgrade_allowed"`
	StoppedMachines  int                               `json:"stopped_machines"`
	CPSchemaVersion  int                               `json:"cp_schema_version"`
	CPRelease        string                            `json:"cp_release"`
	PreviousRelease  string                            `json:"previous_release"`
	IssuedAt         time.Time                         `json:"issued_at"`
	ExpiresAt        time.Time                         `json:"expires_at"`
}
