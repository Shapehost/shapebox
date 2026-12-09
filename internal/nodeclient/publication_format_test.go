package nodeclient

import (
	"context"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"net/http"
	"testing"
	"time"
)

func nodeV2Format() *hostruntime.PublicationFormat {
	return &hostruntime.PublicationFormat{Version: 2, Format: snapshotexport.FormatV2, EncoderProfile: snapshotexport.EncoderProfileV2}
}
func TestPublicationEncoderCapabilityDoesNotInvalidateHistoricalCommand(t *testing.T) {
	c := nodePublicationCommand()
	if !publicationEncoderCompatible(c, "future-toolchain") {
		t.Fatal("legacy publisher gated")
	}
	c.Version = 2
	c.PublicationFormat = nodeV2Format()
	if !c.Valid() || !publicationEncoderCompatible(c, "go1.27.3") {
		t.Fatal("v2 tuple rejected")
	}
	if publicationEncoderCompatible(c, "future-toolchain") || !c.Valid() {
		t.Fatal("unsupported encoder must retain valid historical identity")
	}
	d := hostruntime.ExportDecision{Version: 1, PublicationID: c.PublicationID, OperationID: c.OperationID, CommandSHA256: c.SHA256(), Outcome: "canceled"}
	if !d.ValidFor(c) {
		t.Fatal("historical cancellation unavailable")
	}
}

func TestPublicationBulkWaitCancellationAndPreparedReceiptBypass(t *testing.T) {
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected fresh authority", r.URL.Path)
		http.Error(w, "unexpected", 500)
	}))
	c := open()
	defer c.Close()
	release, err := c.acquirePublicationTransfer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command := nodePublicationCommand()
	state := publicationState{Version: 1, Command: command, CommandSHA256: command.SHA256(), Intent: true}
	settings := publicationBackendSettings{Open: func(context.Context) (snapshotpublication.Backend, func(), error) {
		t.Fatal("canceled waiter opened backend")
		return nil, nil, nil
	}}
	if err = c.publishBytes(ctx, &state, settings, PublicationRuntime{}, "socket"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	restore, _ := publicationRestoreFixture(t, true)
	spec, err := restore.PublicationRestoreSpec()
	if err != nil {
		t.Fatal(err)
	}
	status := hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: restore.SHA256(), State: "prepared"}
	if err = c.savePublicationRestore(restore, publicationRestoreState{Version: 1, Spec: spec, Prepared: &status}); err != nil {
		t.Fatal(err)
	}
	bounded, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err = c.importPublicationBytes(bounded, restore, settings, PublicationRestoreRuntime{}, "socket"); err != nil {
		t.Fatal("prepared receipt blocked behind active transfer", err)
	}
}
