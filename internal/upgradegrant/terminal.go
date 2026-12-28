package upgradegrant

import jsonv2 "encoding/json/v2"

// Terminal is the completed class (ii) service_upgrade capability. It
// requests receipt comparison and cannot establish acceptance or readiness.
type Terminal struct {
	Authorization string `json:"authorization_sha256"`
	Plan          string `json:"plan_sha256"`
	Receipt       string `json:"receipt_sha256"`
	Outcome       string `json:"outcome"`
}

func (r Terminal) Pending() Pending {
	return Pending{Authorization: r.Authorization, Plan: r.Plan}
}

func (r Terminal) Valid() bool {
	return r.Outcome == "completed" && r.Pending().Valid() && receiptDigest.MatchString(r.Receipt)
}

// ParseTerminal accepts any member order. As with ParsePending, reject
// duplicate names and unknown members before storage can normalize them.
func ParseTerminal(raw []byte) (Terminal, bool) {
	var r Terminal
	if len(raw) == 0 || len(raw) > 16<<10 ||
		jsonv2.Unmarshal(raw, &r, jsonv2.RejectUnknownMembers(true)) != nil || !r.Valid() {
		return Terminal{}, false
	}
	return r, true
}
