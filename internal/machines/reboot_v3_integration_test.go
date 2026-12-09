//go:build integration

package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// rebootV3Golden is the well-formed version 3 contract that
// internal/hostruntime proves is refused only by the step 2 gates.
func rebootV3Golden(t *testing.T) (RebootRegistration, hostruntime.RebootRetirementCommand) {
	t.Helper()
	raw, e := os.ReadFile("../hostruntime/testdata/reboot-v3-contract.json")
	if e != nil {
		t.Fatal(e)
	}
	var v3 struct {
		Registration hostruntime.RecoveryRootRegistration `json:"registration"`
		Graph        hostruntime.RecoveryGraph            `json:"graph"`
		Retirement   hostruntime.RebootRetirementCommand  `json:"retirement"`
		Collection   hostruntime.RebootCollectionCommand  `json:"collection"`
	}
	if e = json.Unmarshal(raw, &v3); e != nil || v3.Registration.Version != hostruntime.RebootRegistrationVersion3 || v3.Graph.Version != hostruntime.RebootRegistrationVersion3 {
		t.Fatal("version 3 golden", e)
	}
	return RebootRegistration{Registration: v3.Registration, Graph: v3.Graph}, v3.Retirement
}

// rebootStateDigest hashes every reboot row and the affected machine and
// reservation rows, so a refused call can be shown to write nothing.
func rebootStateDigest(t *testing.T, f *rebootCollectionCP) string {
	t.Helper()
	h := sha256.New()
	for _, q := range []string{
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.id),'[]')::text FROM node_recovery_registrations x`,
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.operation_id),'[]')::text FROM machine_reboot_retirements x`,
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.operation_id),'[]')::text FROM machine_reboot_collections x`,
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.machine_id),'[]')::text FROM machine_reservations x`,
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.id),'[]')::text FROM machines x`,
		`SELECT COALESCE(jsonb_agg(to_jsonb(x) ORDER BY x.node_id),'[]')::text FROM node_recovery_epochs x`,
	} {
		var s string
		if e := f.db.QueryRowContext(f.ctx, q).Scan(&s); e != nil {
			t.Fatal(q, e)
		}
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestRebootV3RefusedAtEveryCPCallSite drives every control-plane reboot entry
// point (design §7 step 2: RegisterRebootRoot, AdmitRebootRetirement,
// AdmitRebootCollection and the rest) and requires the typed
// reboot_registration_v3_unsupported refusal with no row written.
func TestRebootV3RefusedAtEveryCPCallSite(t *testing.T) {
	f := newRebootCollectionCP(t, false, false)
	machine := f.start.MachineID
	v3, _ := rebootV3Golden(t)

	// Input gate: RegisterRebootRoot refuses version 3 before any row,
	// including a version 1 registration paired with a version 3 graph.
	before := rebootStateDigest(t, f)
	requireCPRebootV3Refusal(t, f.s.RegisterRebootRoot(f.ctx, "admin", v3), "registration", ErrInvalid)
	mixed := RebootRegistration{Registration: f.input.Registration, Graph: v3.Graph}
	mixed.Registration.RegistrationID = strings.Repeat("5", 32)
	requireCPRebootV3Refusal(t, f.s.RegisterRebootRoot(f.ctx, "admin", mixed), "graph", ErrInvalid)
	if rebootStateDigest(t, f) != before {
		t.Fatal("refused version 3 registration wrote state")
	}

	// Real version 1 history: fence, completed retirement, a fresh
	// confirmed registration and an admitted collection.
	retirement := f.retire(t, machine, true)
	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	collection, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal("admit collection", e)
	}

	// Stored-row gate. No real path can store a version 3 registration (the
	// input gate above refuses it), so the stored rows are emulated with
	// triggers disabled. Every entry point loads its registration through
	// loadRebootRegistration before it decodes a command, fence or result.
	original := map[string][3]string{}
	for _, id := range []string{f.input.Registration.RegistrationID, next.Registration.RegistrationID} {
		var r, g, c string
		if e := f.db.QueryRowContext(f.ctx, `SELECT registration::text,graph::text,ownership_closure::text FROM node_recovery_registrations WHERE id=$1`, id).Scan(&r, &g, &c); e != nil {
			t.Fatal(e)
		}
		original[id] = [3]string{r, g, c}
	}
	tamper := func(t *testing.T, column, value string) {
		t.Helper()
		tx, e := f.db.BeginTx(f.ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(f.ctx, `SET LOCAL session_replication_role=replica`); e != nil {
			t.Fatal(e)
		}
		for id, rows := range original {
			v := value
			if v == "" {
				v = map[string]string{"registration": rows[0], "graph": rows[1], "ownership_closure": rows[2]}[column]
			}
			if _, e = tx.ExecContext(f.ctx, `UPDATE node_recovery_registrations SET `+column+`=$2::jsonb WHERE id=$1`, id, v); e != nil {
				t.Fatal(e)
			}
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
	}
	v3Raw, _ := json.Marshal(v3.Registration)
	tamper(t, "registration", string(v3Raw))
	stored := rebootStateDigest(t, f)

	current := rebootObservation(f.input.Registration.CurrentGeneration)
	result := hostruntime.RebootRetirementResult{Version: 1, CompletedAt: time.Now().UTC()}
	calls := map[string]func() error{
		"ConfirmRebootRoot": func() error {
			return f.s.ConfirmRebootRoot(f.ctx, f.cert, next.Registration.RegistrationID, next.Registration.SHA256(), current)
		},
		"AdmitRebootRetirement replay": func() error {
			_, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, f.input.Registration.RegistrationID, "retire-"+machine, true)
			return e
		},
		"AdmitRebootRetirement new key": func() error {
			_, e := f.s.AdmitRebootRetirement(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "retire-v3", true)
			return e
		},
		"AuthorizeRebootRetirement": func() error {
			_, e := f.s.AuthorizeRebootRetirement(f.ctx, f.cert, retirement.OperationID)
			return e
		},
		"AuthorizeRebootPreparation": func() error {
			_, e := f.s.AuthorizeRebootPreparation(f.ctx, f.cert, retirement.OperationID)
			return e
		},
		"AuthorizePreparedReboot": func() error {
			_, e := f.s.AuthorizePreparedReboot(f.ctx, f.cert, hostruntime.RebootPreparation{Version: 1, OperationID: retirement.OperationID})
			return e
		},
		"CompleteRebootRetirement": func() error {
			return f.s.CompleteRebootRetirement(f.ctx, f.cert, retirement.OperationID, result)
		},
		"RebootRetirementReceipt": func() error {
			_, e := f.s.RebootRetirementReceipt(f.ctx, f.cert, retirement.OperationID)
			return e
		},
		"AdmitRebootCollection replay": func() error {
			_, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
			return e
		},
		"AdmitRebootCollection new key": func() error {
			_, e := f.s.AdmitRebootCollection(f.ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect-v3", true)
			return e
		},
		"AdmitRebootCollectionRepair": func() error {
			_, e := f.s.AdmitRebootCollectionRepair(f.ctx, "admin", collection.OperationID, 1)
			return e
		},
		"AuthorizeRebootCollection": func() error {
			_, e := f.s.AuthorizeRebootCollection(f.ctx, f.cert, collection.OperationID, current)
			return e
		},
		"CompleteRebootCollection": func() error {
			return f.s.CompleteRebootCollection(f.ctx, f.cert, collection.OperationID, collectionReceipt(collection, next.Graph, f.input.Registration.CurrentGeneration))
		},
		"RebootCollectionReceipt": func() error {
			_, e := f.s.RebootCollectionReceipt(f.ctx, f.cert, collection.OperationID)
			return e
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			requireCPRebootV3Refusal(t, call(), "registration", ErrConflict)
		})
	}
	if rebootStateDigest(t, f) != stored {
		t.Fatal("refused version 3 call wrote state")
	}

	// A stored version 3 graph, or a version 2 ownership closure, beside a
	// version 1 registration is refused typed as well.
	tamper(t, "registration", "")
	v3Graph, _ := json.Marshal(v3.Graph)
	tamper(t, "graph", string(v3Graph))
	requireCPRebootV3Refusal(t, calls["ConfirmRebootRoot"](), "graph", ErrConflict)
	requireCPRebootV3Refusal(t, calls["AdmitRebootCollection replay"](), "graph", ErrConflict)
	tamper(t, "graph", "")
	var closure RebootOwnershipClosure
	if e = json.Unmarshal([]byte(original[next.Registration.RegistrationID][2]), &closure); e != nil {
		t.Fatal(e)
	}
	closure.Version = 2
	closure.Lineages = []RebootOwnerLineage{{OwnerOperationID: f.start.OperationID, MachineID: machine, Incarnations: []RebootLineageIncarnation{{OperationID: f.start.OperationID, GenerationSHA256: f.input.Registration.OldGenerationSHA256}}}}
	closureRaw, _ := json.Marshal(closure)
	tamper(t, "ownership_closure", string(closureRaw))
	requireCPRebootV3Refusal(t, calls["ConfirmRebootRoot"](), "ownership_closure", ErrConflict)
	requireCPRebootV3Refusal(t, calls["AuthorizeRebootCollection"](), "ownership_closure", ErrConflict)

	// Restoring the original rows removes every refusal cause: the emulated
	// version 3 rows were the only reason for the refusals above.
	tamper(t, "ownership_closure", "")
	tx, e := f.db.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	for id := range original {
		if _, _, e := loadRebootRegistration(f.ctx, tx, id); e != nil {
			tx.Rollback()
			t.Fatal("restored version 1 registration refused", id, e)
		}
	}
	tx.Rollback()
	if receipt, e := f.s.RebootRetirementReceipt(f.ctx, f.cert, retirement.OperationID); e != nil || !receipt.Valid() {
		t.Fatal("restored retirement receipt refused", e)
	}
}
