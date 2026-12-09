package httpapi

import (
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/machines"
	"testing"
)

func TestFileStreamHistoricalDeliveryUsesDedicatedWarmPath(t *testing.T) {
	original := fs.Command{TransferID: "historical"}
	grant := executiongrant.Grant{}
	op := filestreamrelay.Operation{Action: "release", Command: original}
	normal := fileStreamControlRequest(machines.FileTransfer{}, op, grant)
	if normal.Operation == nil || normal.WarmCleanup != nil {
		t.Fatal("legacy delivery changed")
	}
	w := fs.WarmCleanup{Command: original, Target: fs.Runtime{StartOperationID: "current"}}
	warm := fileStreamControlRequest(machines.FileTransfer{WarmCleanup: &w}, op, grant)
	if warm.Operation != nil || warm.Open != nil || warm.Renew != nil || warm.WarmCleanup == nil || warm.WarmCleanup.Action != "release" || warm.WarmCleanup.Cleanup.Command != original || warm.WarmCleanup.Cleanup.Target.StartOperationID != "current" {
		t.Fatal("warm cleanup fell back or rewrote original command")
	}
}
