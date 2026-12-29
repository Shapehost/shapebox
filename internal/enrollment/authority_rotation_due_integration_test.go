//go:build integration

package enrollment

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestAuthorityRotationDueStatus(t *testing.T) {
	_, db, ctx := fixture(t)
	from, to := newRotationCA(t), newRotationCA(t)
	ordinary := restart(t, db, from, to.pem)
	st, err := ordinary.NodeCARotationStatus(ctx, "admin")
	if err != nil || st.RotationDue {
		t.Fatal("ordinary rotation status", err)
	}
	raw, err := json.Marshal(st)
	if err != nil || bytes.Contains(raw, []byte(`"rotation_due"`)) {
		t.Fatal("ordinary status changed", err)
	}

	s := restart(t, db, from, to.pem)
	s.SetAuthorityRotationDue(true)
	if denied, err := s.NodeCARotationStatus(ctx, "viewer"); !errors.Is(err, ErrUnauthorized) || denied.RotationDue {
		t.Fatal("viewer could read takeover warning", err)
	}
	check := func(status NodeCARotationStatus, err error, phase string) {
		t.Helper()
		if err != nil || status.Phase != phase || !status.RotationDue {
			t.Fatal("missing takeover warning", phase, err)
		}
		raw, err := json.Marshal(status)
		if err != nil || !bytes.Contains(raw, []byte(`"rotation_due":true`)) {
			t.Fatal("missing warning in administrator response", phase, err)
		}
	}
	st, err = s.NodeCARotationStatus(ctx, "admin")
	check(st, err, NodeCAPhaseSteady)
	st, err = s.StageNodeCA(ctx, "admin", hexID(to.id.CertSHA256))
	check(st, err, NodeCAPhaseStaged)
	// In this empty fleet no node needs to acknowledge the successor.
	// Committing a CA cutover alone cannot prove both keys have rotated.
	st, err = s.CutOverNodeCA(ctx, "admin", hexID(from.id.CertSHA256), hexID(to.id.CertSHA256), nil)
	check(st, err, NodeCAPhaseCutOver)
	st, err = s.NodeCARotationStatus(ctx, "admin")
	check(st, err, NodeCAPhaseCutOver)
}
