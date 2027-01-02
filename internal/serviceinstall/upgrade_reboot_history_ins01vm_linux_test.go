//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestINS01RebootOrder(t *testing.T) {
	q := INS01RebootOrder{Checkpoint: hash([]byte("checkpoint")), OperatorIntent: hash([]byte("operator")), Plan: hash([]byte("plan")),
		PreviousBootID: "b31d8556-8bd5-4419-a417-e2562079b656", BootID: "29de5deb-8246-46cf-b30c-e0858f4ad152"}
	q.Decision = hash([]byte("shapebox/ins01-reboot-rollback/v1\x00" + q.Checkpoint + q.OperatorIntent + q.Plan + q.PreviousBootID + q.BootID))
	if !q.valid() {
		t.Fatal("valid reboot decision refused")
	}
	for _, mutate := range []func(*INS01RebootOrder){
		func(v *INS01RebootOrder) { v.Checkpoint = hash([]byte("other")) },
		func(v *INS01RebootOrder) { v.OperatorIntent = v.Checkpoint },
		func(v *INS01RebootOrder) { v.Plan = v.Checkpoint },
		func(v *INS01RebootOrder) { v.PreviousBootID = v.BootID },
		func(v *INS01RebootOrder) { v.BootID = v.PreviousBootID },
		func(v *INS01RebootOrder) { v.BootID, v.PreviousBootID = v.PreviousBootID, v.BootID },
		func(v *INS01RebootOrder) { v.Decision = v.Plan },
	} {
		v := q
		mutate(&v)
		if v.valid() {
			t.Fatal("accepted substituted order")
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if got, why := INS01RecoverReboot(ctx, nil, "", q); got != nil || why != "reboot-request" {
		t.Fatal("invalid review reached installed guest")
	}
}

func TestINS01RebootCanonicalDocument(t *testing.T) {
	type observation struct{ Plan string }
	in := observation{Plan: strings.Repeat("x", maxJSON)}
	raw, err := json.Marshal(in)
	var got observation
	if err != nil || canonicalUpgradeRecord(string(raw), &got) || !canonicalRebootDocument(raw, len(raw), &got) || got != in {
		t.Fatal("larger public witness must parse separately from a journal entry")
	}
	if canonicalRebootDocument(raw, len(raw)-1, &got) {
		t.Fatal("over limit")
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(raw), ' '), append(bytes.Clone(raw), raw...), []byte(`{"Plan":"a","Plan":"a"}`), []byte(`{"Plan":"a","extra":0}`), []byte(`{"plan":"a"}`)} {
		if canonicalRebootDocument(bad, rebootLimit, &got) {
			t.Fatal("noncanonical witness")
		}
	}
}
