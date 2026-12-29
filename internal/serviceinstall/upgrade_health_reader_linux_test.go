//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestNodeHealthJournalReader(t *testing.T) {
	const cursor = "s=0123456789abcdef0123456789abcdef;i=1;b=0123456789abcdef0123456789abcdef;m=1;t=1;x=1"
	base := []string{
		"--boot=0", "--unit=shapebox-node.service", "--output=json", "-q", "--no-pager",
		"--output-fields=__CURSOR,_BOOT_ID,__MONOTONIC_TIMESTAMP,MESSAGE,_PID,_SYSTEMD_UNIT,UNIT,_SYSTEMD_INVOCATION_ID,INVOCATION_ID,MESSAGE_ID,_LINE_BREAK,JOB_TYPE,JOB_RESULT",
	}
	t.Run("anchor", func(t *testing.T) {
		got, err := nodeHealthJournalArgs("")
		if err != nil || !slices.Equal(got, append(base, "-n", "1")) {
			t.Fatalf("anchor args %q, %v", got, err)
		}
	})
	t.Run("inclusive", func(t *testing.T) {
		got, err := nodeHealthJournalArgs(cursor)
		if err != nil || !slices.Equal(got, append(base, "--cursor="+cursor)) {
			t.Fatalf("cursor args %q, %v", got, err)
		}
	})
	refused := func(t *testing.T, got []byte, err error) {
		t.Helper()
		if got != nil || err != ErrRecoveryRequired {
			t.Fatal("expected recovery without partial output or diagnostics")
		}
	}
	t.Run("invalid_cursor", func(t *testing.T) {
		got, err := readNodeHealthJournal(t.Context(), cursor+"\n")
		refused(t, got, err)
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer stop()
		for _, bad := range []context.Context{nil, ctx, expired} {
			got, err := readNodeHealthJournal(bad, "")
			refused(t, got, err)
		}
	})
	t.Run("exact_limit", func(t *testing.T) {
		out := nodeJournalOutput{limit: nodeJournalMaxBytes}
		want := bytes.Repeat([]byte("x"), 1<<20)
		n, writeErr := out.Write(want)
		got, err := out.result(t.Context(), writeErr)
		if n != len(want) || err != nil || !bytes.Equal(got, want) {
			t.Fatal("exactly 1 MiB should fit")
		}
	})
	for _, name := range []string{"overflow", "stderr", "failed", "empty"} {
		t.Run(name, func(t *testing.T) {
			out := nodeJournalOutput{limit: nodeJournalMaxBytes}
			if name != "empty" {
				if _, err := out.Write([]byte("partial")); err != nil {
					t.Fatal(err)
				}
			}
			var runErr error
			switch name {
			case "overflow":
				_, runErr = out.Write(make([]byte, 1<<20))
			case "stderr":
				var stderr nodeJournalOutput
				_, runErr = stderr.Write([]byte("diagnostic"))
			case "failed":
				runErr = errors.New("private command failure")
			}
			got, err := out.result(t.Context(), runErr)
			refused(t, got, err)
		})
	}
	t.Run("clock", func(t *testing.T) {
		first, err := nodeHealthUsec()
		second, nextErr := nodeHealthUsec()
		if err != nil || nextErr != nil || first == 0 || second < first {
			t.Fatal("expected positive monotonic timestamps")
		}
	})
}
