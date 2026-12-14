package machines

import "encoding/json"

// upgradeIssueRequest holds the caller inputs for class (ii). The signed
// manifest pins the replacement executable. The administrator and request
// key identify the retry slot separately from these inputs.
type upgradeIssueRequest struct {
	NodeID           string `json:"node_id"`
	InstallSHA256    string `json:"install_receipt_sha256"`
	GenerationSHA256 string `json:"generation_sha256"`
	ManifestSHA256   string `json:"manifest_sha256"`
	PolicyID         string `json:"policy_id"`
	ValiditySeconds  int    `json:"validity_seconds"`
}

// The compact JSON field order is part of the stored v1 request digest.
// Identical retries reuse the original server-assigned IDs, times and signature.
func (r upgradeIssueRequest) digest() (string, error) {
	if !commandID.MatchString(r.NodeID) || !commandID.MatchString(r.PolicyID) ||
		!commandHash.MatchString(r.InstallSHA256) || !commandHash.MatchString(r.GenerationSHA256) ||
		!commandHash.MatchString(r.ManifestSHA256) || r.ValiditySeconds < 1 || r.ValiditySeconds > 1800 {
		return "", ErrInvalid
	}
	raw, err := json.Marshal(struct {
		Version int    `json:"version"`
		Class   string `json:"class"`
		upgradeIssueRequest
	}{1, "ii", r})
	if err != nil {
		return "", err
	}
	return upgradeHistoryHash(raw), nil
}
