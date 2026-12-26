//go:build integration && (darwin || linux)

package machines_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

func TestScheduledFencedDiskRecovery(t *testing.T) {
	// Only Linux supports the worker's descriptor-relative command journals.
	if runtime.GOOS != "linux" {
		machines.CheckScheduledFencedDiskRecovery(t, nil)
		return
	}
	machines.CheckScheduledFencedDiskRecovery(t, recoveryWorker)
}

func recoveryWorker(store snapshotpublication.Backend, publicKey string, issuer *nodepki.Issuer, disks [2]*os.File) machines.RecoveryDelivery {
	return func(t *testing.T, db *sql.DB, s *machines.Store, backend machines.PublicationBackend) (string, *x509.Certificate, func(machines.Command)) {
		setup := time.Now()
		cfg, cert := recoveredClient(t, db, s, issuer, backend)
		enrolled := time.Now()
		target := cfg.ExpectedNodeID
		return target, cert, func(cmd machines.Command) {
			admitted := time.Now()
			var delivered, imported, reopening, authorized time.Time
			helper, check := recoveredRuntime(t, cmd, publicKey, disks)
			opens := 0
			open := func(context.Context) (snapshotpublication.Backend, func(), error) {
				opens++
				return store, nil, nil
			}
			spec, err := cmd.PublicationRestoreSpec()
			if err != nil {
				t.Fatal(err)
			}
			expected, err := json.Marshal(struct {
				Version  int                                 `json:"version"`
				Spec     hostruntime.PublicationRestoreSpec  `json:"spec"`
				Prepared hostruntime.PublicationImportStatus `json:"prepared"`
			}{1, spec, hostruntime.PublicationImportStatus{Version: 1, Spec: spec, CommandSHA256: cmd.SHA256(), State: "prepared"}})
			if err != nil {
				t.Fatal(err)
			}
			pass := func(receive bool) {
				t.Helper()
				client, err := nodeclient.Open(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if err := client.SetPublicationBackend(backend, open); err != nil {
					t.Fatal(err)
				}
				if err := client.SetPublicationRestoreRuntime(helper); err != nil {
					t.Fatal(err)
				}
				stop := errors.New("stop before guest launch")
				starts := 0
				client.SetRuntimeHelpers(func(_ context.Context, _ string, c machines.Command, grant executiongrant.Grant) (hostruntime.PersistentStatus, error) {
					starts++
					if receive || c.SHA256() != cmd.SHA256() {
						t.Fatal("unexpected launch attempt")
					}
					if err := executiongrant.VerifyFor(publicKey, grant, cmd.SHA256(), target, cmd.NodeGeneration, cmd.OperationID, time.Now()); err != nil {
						t.Fatal("start grant", err)
					}
					authorized = time.Now()
					return hostruntime.PersistentStatus{}, stop
				}, nil, nil)
				if receive {
					receipt, err := client.ReceiveCommand(t.Context())
					if err != nil || receipt == nil || receipt.OperationID != cmd.OperationID || receipt.CommandSHA256 != cmd.SHA256() || receipt.NodeID != target {
						t.Fatal("worker delivery", err)
					}
					delivered = time.Now()
					if _, err := client.RuntimeCommand(t.Context(), cmd.OperationID, "start"); err == nil || err.Error() != "publication restore import not prepared" {
						t.Fatal("start before import", err)
					}
				}
				if err := client.ReconcilePublicationRestores(t.Context()); err != nil {
					t.Fatal("worker import", err)
				}
				if receive {
					imported = time.Now()
				} else {
					if _, err := client.RuntimeCommand(t.Context(), cmd.OperationID, "start"); !errors.Is(err, stop) || starts != 1 {
						t.Fatal("start after reopening prepared import", err)
					}
				}
				got, err := os.ReadFile(filepath.Join(cfg.StateDirectory, "publication-restores", cmd.OperationID+".json"))
				if err != nil || !bytes.Equal(got, expected) {
					t.Fatal("unexpected prepared journal", err)
				}
				if opens != 1 {
					t.Fatal("unexpected backend open count", opens)
				}
				check()
			}
			pass(true)
			reopening = time.Now()
			pass(false)
			stamps := []time.Time{setup, enrolled, admitted, delivered, imported, reopening, authorized}
			for i := 1; i < len(stamps); i++ {
				if stamps[i].Before(stamps[i-1]) {
					t.Fatal("out of order worker measurement", i)
				}
			}
			t.Logf("scheduled disk worker setup_enroll_heartbeat=%s qualification_admission=%s delivery=%s start_refusal_and_import=%s journal_check_close=%s reopen_to_authorized=%s", enrolled.Sub(setup), admitted.Sub(enrolled), delivered.Sub(admitted), imported.Sub(delivered), reopening.Sub(imported), authorized.Sub(reopening))
		}
	}
}
