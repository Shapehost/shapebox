package cprecovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestScratchCondition(t *testing.T) {
	for _, code := range []string{"55006", "42501", "3D000", "57014", "55P03", "other", "00000", "secret\n"} {
		pg := &pgconn.PgError{Code: code, Message: "private detail", Detail: "private database"}
		want := "SQLSTATE " + code
		if code == "other" || code == "00000" || code == "secret\n" {
			want = "unavailable"
		}
		if got := scratchCondition(fmt.Errorf("private connection: %w", pg)); got != want {
			t.Fatal(got)
		}
	}
	if scratchCondition(context.DeadlineExceeded) != "deadline exceeded" || scratchCondition(errors.New("secret")) != "unavailable" {
		t.Fatal("unclassified failure")
	}
}

func TestRestoreCheckResult(t *testing.T) {
	primary := &PrivilegeError{Stage: "restore_check", Privilege: "USAGE", Grant: strings.Repeat("x", 350)}
	cleanup := refuse("restore_check", "scratch cleanup unverified for ac_backup_verify_"+strings.Repeat("b", 32)+" (OID 4294967295). Confirm identity before manual cleanup. Drop SQLSTATE 55006")
	if restoreCheckResult(primary, nil) != primary || restoreCheckResult(nil, cleanup) != cleanup || restoreCheckResult(nil, nil) != nil {
		t.Fatal("single result changed")
	}
	err := restoreCheckResult(primary, cleanup)
	var typed *PrivilegeError
	if !errors.Is(err, ErrRefused) || !errors.Is(err, cleanup) || !errors.As(err, &typed) || typed != primary || !strings.HasSuffix(err.Error(), primary.Error()) {
		t.Fatal("lost typed failure")
	}
	reason := sanitizeReason(err)
	if len(reason) != 300 || !strings.HasPrefix(reason, sanitizeReason(cleanup)) {
		t.Fatal("truncated cleanup warning", reason)
	}
}
