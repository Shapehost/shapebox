package machines

import "encoding/binary"

// The operator retains InvalidThrough independently of the project database.
// A restore invalidates every generation through that floor, inclusively.
// Before the first restore the floor is zero.
type customerApproval struct {
	Installation, Assignment, Receipt [32]byte
	Project, BindingID                string
	Generation, InvalidThrough        int64
}

// A fresh challenge binds the exact assignment and proof receipt to one
// installation and reservation. The message alone grants no routing rights.
func (p customerApproval) message(nonce [32]byte) ([]byte, error) {
	if nonce == [32]byte{} || p.Installation == [32]byte{} || p.Assignment == [32]byte{} || p.Receipt == [32]byte{} ||
		!commandID.MatchString(p.Project) || !commandID.MatchString(p.BindingID) ||
		p.InvalidThrough < 0 || p.InvalidThrough >= p.Generation || p.Generation > 1<<53-1 {
		return nil, ErrInvalid
	}
	// Both IDs are exactly 32 lowercase hexadecimal ASCII bytes.
	const domain = "shapebox/customer-preview-approval/v1\x00"
	b := make([]byte, 0, len(domain)+6*32+2*8)
	b = append(b, domain...)
	b = append(b, nonce[:]...)
	b = append(b, p.Installation[:]...)
	b = append(b, p.Assignment[:]...)
	b = append(b, p.Receipt[:]...)
	b = append(b, p.Project...)
	b = append(b, p.BindingID...)
	b = binary.BigEndian.AppendUint64(b, uint64(p.Generation))
	b = binary.BigEndian.AppendUint64(b, uint64(p.InvalidThrough))
	return b, nil
}
