package serviceinstall

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestVerifyRebootRequest(t *testing.T) {
	valid := RebootVerification{hash([]byte("checkpoint")), hash([]byte("intent")), hash([]byte("receipt")), hash([]byte("health"))}
	if !valid.Valid() {
		t.Fatal("valid pins refused")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx            context.Context
		plan, recovery string
		pins           RebootVerification
	}{
		{nil, "/p", "/r", valid}, {ctx, "/p", "/r", valid},
		{t.Context(), "p", "/r", valid}, {t.Context(), "/p", "r", valid}, {t.Context(), "/p", "/p", valid},
		{t.Context(), "/p", "/r/.", valid}, {t.Context(), "/", "/r", valid}, {t.Context(), "/p", "/r", RebootVerification{}},
	} {
		r, err := VerifyRebootRollback(tc.ctx, tc.plan, tc.recovery, tc.pins)
		if !errors.Is(err, ErrRecoveryRequired) || r != (VerifiedReboot{}) {
			t.Fatal("unsafe request reached reader")
		}
	}
	for _, v := range []string{"", strings.Repeat("0", 64), valid.OperatorIntentSHA256, strings.ToUpper(valid.CheckpointSHA256), valid.ReceiptSHA256 + "0", valid.QualificationSHA256, "not-a-pin"} {
		got := valid
		got.CheckpointSHA256 = v
		if got.Valid() {
			t.Fatal("invalid origin")
		}
	}
}
