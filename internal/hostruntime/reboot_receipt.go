package hostruntime

// RebootRetirementReceipt carries historical completion evidence only. Its
// separate wire shape contains no execution grant and is not a helper request.
type RebootRetirementReceipt struct {
	Command RebootRetirementCommand `json:"command"`
	Graph   RecoveryGraph           `json:"graph"`
	Result  RebootRetirementResult  `json:"result"`
}

func (r RebootRetirementReceipt) Valid() bool {
	return r.Result.ValidFor(r.Command, r.Graph)
}
