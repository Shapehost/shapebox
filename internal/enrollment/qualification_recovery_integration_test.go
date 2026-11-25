//go:build integration

package enrollment

import (
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQualificationStatusRetirementPreservesAcceptedHistory(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	key := strings.Repeat("1", 32)
	generation := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, key, generation)
	if e != nil {
		t.Fatal(e)
	}
	accepted, e := s.AcceptQualification(ctx, cert, qualificationReceipt(q))
	if e != nil {
		t.Fatal(e)
	}
	// Six minutes pass: the challenge window has closed.
	ageQualifications(t, ctx, db, 6*time.Minute, `id=$2`, q.ID)
	accepted.AcceptedAt = accepted.AcceptedAt.Add(-6 * time.Minute)
	accepted.ValidUntil = accepted.ValidUntil.Add(-6 * time.Minute)

	if _, e = s.Heartbeat(ctx, cert, 2, qualificationCaps(strings.Repeat("f", 64))); e != nil {
		t.Fatal(e)
	}
	status, e := s.QualificationStatus(ctx, cert, key)
	if e != nil || !status.Found || status.Accepted == nil || !reflect.DeepEqual(*status.Accepted, accepted) {
		t.Fatal(status, e)
	}
	input := QualificationRetirement{Key: key, RetirementKey: strings.Repeat("2", 32), ChallengeID: q.ID, Epoch: q.Epoch, GenerationSHA256: q.GenerationSHA256}
	otherTicket, e := s.Issue(ctx, "admin", "pool", "other-recovery", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	otherIdentity, e := s.Redeem(ctx, otherTicket.Token, csr(t))
	if e != nil {
		t.Fatal(e)
	}
	otherCert := leaf(t, otherIdentity)
	otherStatus, e := s.QualificationStatus(ctx, otherCert, key)
	if e != nil || otherStatus.Found {
		t.Fatal("cross-node history disclosed", otherStatus, e)
	}
	if _, e = s.RetireQualification(ctx, otherCert, input); !errors.Is(e, ErrUnavailable) {
		t.Fatal("cross-node retirement", e)
	}
	wrong := input
	wrong.Epoch++
	if _, e = s.RetireQualification(ctx, cert, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	retired, e := s.RetireQualification(ctx, cert, input)
	if e != nil || retired.RetiredAt == nil || !reflect.DeepEqual(retired.Accepted, status.Accepted) {
		t.Fatal(retired, e)
	}
	again, e := s.RetireQualification(ctx, cert, input)
	if e != nil || !reflect.DeepEqual(again, retired) {
		t.Fatal("retirement replay changed", e)
	}
	wrong = input
	wrong.RetirementKey = strings.Repeat("3", 32)
	if _, e = s.RetireQualification(ctx, cert, wrong); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	var absent bool
	if e = db.QueryRowContext(ctx, `SELECT qualification_id IS NULL AND qualification_valid_until IS NULL FROM nodes WHERE id=$1`, identity.NodeID).Scan(&absent); e != nil || !absent {
		t.Fatal(absent, e)
	}
	missing, e := s.QualificationStatus(ctx, cert, strings.Repeat("4", 32))
	if e != nil || missing.Found {
		t.Fatal(missing, e)
	}
	if e = s.Revoke(ctx, "admin", identity.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.QualificationStatus(ctx, cert, key); e == nil {
		t.Fatal("revoked status accepted")
	}
	if _, e = s.RetireQualification(ctx, cert, input); e == nil {
		t.Fatal("revoked retirement accepted")
	}
}
func TestConcurrentAcceptRetireCannotReviveQualification(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	key := strings.Repeat("1", 32)
	generation := qualificationDigest()
	if _, e := s.Heartbeat(ctx, cert, 1, qualificationCaps(generation)); e != nil {
		t.Fatal(e)
	}
	q, e := s.Challenge(ctx, cert, key, generation)
	if e != nil {
		t.Fatal(e)
	}
	input := QualificationRetirement{key, strings.Repeat("2", 32), q.ID, q.Epoch, q.GenerationSHA256}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, e := s.AcceptQualification(ctx, cert, qualificationReceipt(q))
		if e != nil && !errors.Is(e, ErrUnavailable) {
			errs <- e
		}
	}()
	go func() {
		defer wg.Done()
		_, e := s.RetireQualification(ctx, cert, input)
		if e != nil {
			errs <- e
		}
	}()
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if _, e = s.AcceptQualification(ctx, cert, qualificationReceipt(q)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("retired acceptance replay", e)
	}
	if _, e = s.Challenge(ctx, cert, key, generation); !errors.Is(e, ErrUnavailable) {
		t.Fatal("retired challenge replay", e)
	}
	var absent bool
	if e = db.QueryRowContext(ctx, `SELECT qualification_id IS NULL AND qualification_valid_until IS NULL FROM nodes WHERE id=$1`, identity.NodeID).Scan(&absent); e != nil || !absent {
		t.Fatal(absent, e)
	}
	if _, e = s.Challenge(ctx, cert, strings.Repeat("3", 32), generation); e != nil {
		t.Fatal("retired pending blocked replacement", e)
	}
}
