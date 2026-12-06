package main

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestAuditVerifyUsage(t *testing.T) {
	for _, args := range [][]string{
		{"audit"},
		{"audit", "check"},
		{"audit", "verify"},
		{"audit", "verify", "--config", "/a", "--database-url-file", "/b"},
		{"audit", "verify", "--database-url-file", "/b", "--from-seq", "0"},
		{"audit", "verify", "--database-url-file", "/b", "extra"},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || err.Error() != auditVerifyUsage || out.Len() != 0 || commandFailure(err, io.Discard) != 1 {
			t.Fatal(args, err)
		}
	}
	if commandFailure(errAuditVerifyFailed, io.Discard) != 4 || commandFailure(errors.New("x"), io.Discard) != 1 {
		t.Fatal("exit codes")
	}
	if err := run([]string{"audit", "verify", "--database-url-file", "relative.url"}, io.Discard); err == nil || err.Error() != "database URL file unreadable" {
		t.Fatal(err)
	}
}
