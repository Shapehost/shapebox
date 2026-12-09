package hostruntime

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
)

// FileStreamRepairRequest is a local root operator's guest file-stream
// journal diagnosis or repair (BRW-80) for the running machine started by
// the exact operation and command. It travels only on the root-only operator
// socket; the guest re-checks that the target is its current repair-kind
// fault before it moves anything.
type FileStreamRepairRequest struct {
	OperationID   string                        `json:"operation_id"`
	CommandSHA256 string                        `json:"command_sha256"`
	Repair        guestfilestream.RepairRequest `json:"repair"`
}

func (r FileStreamRepairRequest) Valid() bool {
	return operationPattern.MatchString(r.OperationID) && digestPattern.MatchString(r.CommandSHA256) && r.Repair.Validate() == nil
}

// fileStreamRepairLease bounds one operator exchange with the guest.
const fileStreamRepairLease = 25 * time.Second

func (m *PersistentManager) FileStreamRepair(ctx context.Context, r FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
	var zero guestfilestream.RepairReport
	if !r.Valid() {
		return zero, ErrInvalid
	}
	b, call, finish, e := m.beginFileStream(ctx, guestfilestream.Runtime{StartOperationID: r.OperationID, StartCommandSHA256: r.CommandSHA256})
	if e != nil {
		return zero, e
	}
	defer finish()
	repair := r.Repair
	q := guestfilestreambridge.Request{Version: guestfilestream.Version, Operation: "repair", Repair: &repair, ExpiresAt: time.Now().UTC().Add(fileStreamRepairLease)}
	conn, response, e := fileStreamExchange(call, b, q)
	if e != nil {
		return zero, e
	}
	conn.Close()
	// fileStreamExchange accepted the response for q; check it again here so
	// that this method never returns an unbound report.
	if response.Repair == nil || !response.Repair.ValidFor(r.Repair) {
		return zero, ErrInvalid
	}
	return *response.Repair, nil
}

func (f *PersistentFleet) FileStreamRepair(ctx context.Context, r FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
	if !r.Valid() {
		return guestfilestream.RepairReport{}, ErrInvalid
	}
	m, e := f.ptyOwner(r.OperationID, r.CommandSHA256)
	if e != nil {
		return guestfilestream.RepairReport{}, e
	}
	return m.FileStreamRepair(ctx, r)
}
