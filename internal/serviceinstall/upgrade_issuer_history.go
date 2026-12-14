package serviceinstall

import (
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

// Private offline projection for one installation under one execution key.
// Only committed issuances appear here. Retries reuse their original entry.
type upgradeIssuerEntry struct {
	Sequence         int             `json:"sequence"`
	Parent           string          `json:"parent_sha256"`
	AdminID          string          `json:"admin_id"`
	RequestKeySHA256 string          `json:"request_key_sha256"`
	Authorization    json.RawMessage `json:"authorization"`
}

type upgradeIssuerHead struct {
	Count  int
	SHA256 string
}

func initialUpgradeIssuerHead(node, installReceipt string) upgradeIssuerHead {
	return upgradeIssuerHead{0, hash([]byte("linux_node_service_upgrade_issuer/v1\x00" + node + installReceipt))}
}

// verifyUpgradeIssuerHistory requires an independent previously accepted
// prefix AND a current head. Trust in either cannot come from the supplied
// rows. The node's separately verified receipt chain may omit unused grants.
func verifyUpgradeIssuerHistory(node, installReceipt string, trust []byte, prior, current upgradeIssuerHead, rows []string, consumed upgradeConsumption) error {
	if !upgradeID.MatchString(node) || !validHash(installReceipt) || rows == nil || len(rows) > 1024 ||
		prior.Count < 0 || prior.Count > len(rows) || current.Count != len(rows) || consumed == nil || len(consumed) > len(rows) {
		return ErrRecoveryRequired
	}
	var keys runtimeTrustDocument
	if len(trust) > maxJSON || validateRuntimeTrust(trust) != nil || decode(trust, &keys) != nil || keys.NodeID != node {
		return ErrRecoveryRequired
	}
	head := initialUpgradeIssuerHead(node, installReceipt)
	prefix := head
	requests := make(map[[2]string]bool)
	ids := make(map[string]bool)
	matched := 0
	var issued time.Time
	remaining := 16 << 20
	for _, raw := range rows {
		var row upgradeIssuerEntry
		var envelope upgradeAuthorization
		if len(raw) > remaining || !canonicalUpgradeRecord(raw, &row) ||
			row.Sequence != head.Count+1 || row.Parent != head.SHA256 || !upgradeID.MatchString(row.AdminID) ||
			!validHash(row.RequestKeySHA256) || row.RequestKeySHA256 == hash(nil) ||
			decode(row.Authorization, &envelope) != nil {
			return ErrRecoveryRequired
		}
		remaining -= len(raw)
		// Historical signatures are checked at issuance. This does not extend
		// their lifetime or authorize replay on a node.
		a, err := verifyUpgradeAuthorization(row.Authorization, trust, node, envelope.Payload.IssuedAt)
		request := [2]string{row.AdminID, row.RequestKeySHA256}
		if err != nil || !validHash(a.GenerationSHA256) || !validHash(a.ManifestSHA256) ||
			a.IssuedAt.Before(issued) || ids[a.ID] || requests[request] {
			return ErrRecoveryRequired
		}
		// Unused grants never reach the node's release compatibility check.
		// Verify the signed CP release pair even in that case.
		if a.PreviousRelease != "" {
			if order, err := release.CompareVersions(a.PreviousRelease, a.CPRelease); err != nil || order >= 0 {
				return ErrRecoveryRequired
			}
		} else if _, err := release.CompareVersions(a.CPRelease, a.CPRelease); err != nil {
			return ErrRecoveryRequired
		}
		if id, ok := consumed[hash(row.Authorization)]; ok {
			if id != a.ID {
				return ErrRecoveryRequired
			}
			matched++
		}
		ids[a.ID], requests[request] = true, true
		issued = a.IssuedAt
		head = upgradeIssuerHead{row.Sequence, hash([]byte(raw))}
		if head.Count == prior.Count {
			prefix = head
		}
	}
	if head != current || prefix != prior || matched != len(consumed) {
		return ErrRecoveryRequired
	}
	return nil
}
