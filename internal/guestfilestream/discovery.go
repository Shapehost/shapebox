package guestfilestream

// Discovery binds an outstanding CP challenge to an exact runtime assignment.
// Epoch fields must be empty; only the guest's live process supplies them.
type Discovery struct {
	Version     int    `json:"version"`
	TransferID  string `json:"transfer_id"`
	ChallengeID string `json:"challenge_id"`
	Runtime
}

func (d Discovery) Validate() error {
	r := d.Runtime
	if d.Version != Version || !idPattern.MatchString(d.TransferID) || !idPattern.MatchString(d.ChallengeID) || r.GuestBootID != "" || r.AgentEpoch != "" || !idPattern.MatchString(r.ProjectID) || !idPattern.MatchString(r.MachineID) || !idPattern.MatchString(r.AssignmentID) || !idPattern.MatchString(r.StartOperationID) || !digestPattern.MatchString(r.StartCommandSHA256) || !nodePattern.MatchString(r.NodeID) || !digestPattern.MatchString(r.NodeGenerationSHA256) || r.MachineGeneration < 1 || r.AssignmentEpoch < 1 {
		return ErrInvalid
	}
	return nil
}
func (d Discovery) SHA256() (string, error) {
	if e := d.Validate(); e != nil {
		return "", e
	}
	return digest(d)
}

type DiscoveryResult struct {
	Version       int       `json:"version"`
	Discovery     Discovery `json:"discovery"`
	RequestSHA256 string    `json:"request_sha256"`
	GuestBootID   string    `json:"guest_boot_id"`
	AgentEpoch    string    `json:"agent_epoch"`
}

func (r DiscoveryResult) ValidFor(d Discovery) bool {
	h, e := d.SHA256()
	return e == nil && r.Version == Version && r.Discovery == d && r.RequestSHA256 == h && bootPattern.MatchString(r.GuestBootID) && idPattern.MatchString(r.AgentEpoch)
}
