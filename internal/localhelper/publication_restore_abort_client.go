package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

type RuntimePublicationRestoreAbortRequest struct {
	Command machines.Command                   `json:"command"`
	Abort   hostruntime.PublicationImportAbort `json:"abort"`
	Grant   executiongrant.Grant               `json:"grant"`
}

func RuntimePublicationRestoreAbort(ctx context.Context, socket string, in RuntimePublicationRestoreAbortRequest) (hostruntime.PublicationImportAbortReceipt, error) {
	var receipt hostruntime.PublicationImportAbortReceipt
	spec, err := in.Command.PublicationRestoreSpec()
	if err != nil {
		return receipt, err
	}
	if !in.Abort.ValidFor(spec) {
		return receipt, errors.New("publication import abort binding differs")
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return receipt, err
	}
	if err = helperRequest(ctx, socket, 0, 30*time.Second, http.MethodPost, "/v1/linux-runtime/publication-restore/abort", bytes.NewReader(raw), &receipt); err != nil {
		return receipt, err
	}
	if !receipt.ValidFor(in.Abort) {
		return hostruntime.PublicationImportAbortReceipt{}, errors.New("invalid publication import abort receipt")
	}
	return receipt, nil
}
func RuntimePublicationRestoreAbortLookup(ctx context.Context, socket string, command machines.Command, abort hostruntime.PublicationImportAbort) (hostruntime.PublicationImportAbortReceipt, bool, error) {
	var zero hostruntime.PublicationImportAbortReceipt
	spec, err := command.PublicationRestoreSpec()
	if err != nil {
		return zero, false, err
	}
	if !abort.ValidFor(spec) {
		return zero, false, errors.New("publication import abort lookup binding differs")
	}
	raw, err := json.Marshal(struct {
		Command machines.Command                   `json:"command"`
		Abort   hostruntime.PublicationImportAbort `json:"abort"`
	}{command, abort})
	if err != nil {
		return zero, false, err
	}
	var reply struct {
		Version     int                                        `json:"version"`
		AbortSHA256 string                                     `json:"abort_sha256"`
		Found       bool                                       `json:"found"`
		Receipt     *hostruntime.PublicationImportAbortReceipt `json:"receipt,omitempty"`
	}
	if err = helperRequest(ctx, socket, 0, 30*time.Second, http.MethodPost, "/v1/linux-runtime/publication-restore/abort-lookup", bytes.NewReader(raw), &reply); err != nil {
		return zero, false, err
	}
	if reply.Version != 1 || reply.AbortSHA256 != abort.SHA256() || reply.Found != (reply.Receipt != nil) {
		return zero, false, errors.New("invalid publication import abort lookup")
	}
	if !reply.Found {
		return zero, false, nil
	}
	if !reply.Receipt.ValidFor(abort) {
		return zero, false, errors.New("publication import abort lookup receipt differs")
	}
	return *reply.Receipt, true, nil
}
