package serviceinstall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
)

func healthJournalCursor(index int) string {
	return fmt.Sprintf("s=0023456789abcdef0123456789abcdef;i=%x;b=0e7f148c23214687bc907fed3847c1af;m=%x;t=12345678;x=abc", index, index)
}

func healthJournalFixture() (nodeJournalWindow, []map[string]string) {
	w := nodeJournalWindow{
		bootID:     "0e7f148c-2321-4687-bc90-7fed3847c1af",
		invocation: "aa55aa55aa55aa55aa55aa55aa55aa55",
		cursor:     healthJournalCursor(1), pid: 423, from: 1000000, started: 2000000, until: 62000000,
	}
	const unit = "shapebox-node.service"
	boot := strings.ReplaceAll(w.bootID, "-", "")
	return w, []map[string]string{
		{"__CURSOR": w.cursor, "_BOOT_ID": boot, "__MONOTONIC_TIMESTAMP": "900000", "_PID": "1", "UNIT": unit, "_SYSTEMD_UNIT": "init.scope", "MESSAGE": "Stopped Shapebox node."},
		{"__CURSOR": healthJournalCursor(2), "_BOOT_ID": boot, "__MONOTONIC_TIMESTAMP": "1000000", "_PID": "1", "UNIT": unit, "MESSAGE": "Started Shapebox node."},
		{"__CURSOR": healthJournalCursor(3), "_BOOT_ID": boot, "__MONOTONIC_TIMESTAMP": "2000000", "_PID": "423", "_SYSTEMD_UNIT": unit, "_SYSTEMD_INVOCATION_ID": w.invocation, "MESSAGE": "agent running"},
		{"__CURSOR": healthJournalCursor(4), "_BOOT_ID": boot, "__MONOTONIC_TIMESTAMP": "62000000", "_PID": "423", "_SYSTEMD_UNIT": unit, "_SYSTEMD_INVOCATION_ID": w.invocation, "MESSAGE": "control plane connected"},
	}
}

func encodeHealthJournal(t *testing.T, rows []map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, row := range rows {
		if err := enc.Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestUpgradeHealthJournal(t *testing.T) {
	w, rows := healthJournalFixture()
	// The retained stop precedes this start. Neither a manager start nor
	// the retained cursor alone proves the current agent produced a row.
	for _, sample := range [][]map[string]string{rows, {rows[0], rows[2]}} {
		if err := w.verify(encodeHealthJournal(t, sample)); err != nil {
			t.Fatal("valid journal", err)
		}
	}
	for name, sample := range map[string][]map[string]string{
		"empty": nil, "only_anchor": rows[:1], "only_manager": rows[:2], "lost_anchor": rows[1:],
		"duplicate_cursor": {rows[0], rows[1], rows[2], rows[2]}, "reordered": {rows[0], rows[3], rows[2]},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(w.verify(encodeHealthJournal(t, sample)), ErrRecoveryRequired) {
				t.Fatal("accepted incomplete or discontinuous journal")
			}
		})
	}
}

func TestUpgradeHealthJournalAttribution(t *testing.T) {
	for _, tc := range []struct {
		name       string
		row        int
		key, value string
	}{
		{"wrong_anchor", 0, "__CURSOR", healthJournalCursor(5)},
		{"anchor_boot", 0, "_BOOT_ID", strings.Repeat("a", 32)},
		{"anchor_unit", 0, "UNIT", "other.service"},
		{"late_anchor", 0, "__MONOTONIC_TIMESTAMP", "1000001"},
		{"before_window", 1, "__MONOTONIC_TIMESTAMP", "999999"},
		{"manager_unit", 1, "UNIT", "other.service"},
		{"manager_pid", 1, "_PID", "2"},
		{"manager_scope", 1, "_SYSTEMD_UNIT", "other.service"},
		{"manager_invocation", 1, "INVOCATION_ID", strings.Repeat("c", 32)},
		{"boot", 2, "_BOOT_ID", strings.Repeat("b", 32)},
		{"invocation", 2, "_SYSTEMD_INVOCATION_ID", strings.Repeat("b", 32)},
		{"pid", 2, "_PID", "424"},
		{"padded_pid", 2, "_PID", "0423"},
		{"unit", 2, "_SYSTEMD_UNIT", "shapebox-helper.service"},
		{"before_start", 2, "__MONOTONIC_TIMESTAMP", "1999999"},
		{"after_window", 3, "__MONOTONIC_TIMESTAMP", "62000001"},
		{"padded_time", 2, "__MONOTONIC_TIMESTAMP", "02000000"},
		{"overflow", 2, "__MONOTONIC_TIMESTAMP", "18446744073709551616"},
		{"reused_anchor", 3, "__CURSOR", healthJournalCursor(1)},
		{"bad_cursor", 2, "__CURSOR", "x\ny"},
		{"empty_message", 2, "MESSAGE", ""},
		{"multiline", 2, "MESSAGE", "start\nend"},
		{"truncated", 2, "_LINE_BREAK", "line-max"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, rows := healthJournalFixture()
			rows[tc.row][tc.key] = tc.value
			if !errors.Is(w.verify(encodeHealthJournal(t, rows)), ErrRecoveryRequired) {
				t.Fatal("accepted changed journal field")
			}
		})
	}
}

func TestUpgradeHealthJournalFailure(t *testing.T) {
	for _, msg := range []string{
		"NODE AGENT FAILED", "node revoked by control plane", "revocation detail: reason",
		"panic: example", "fatal error: example", "Main process exited, code=exited, status=0/SUCCESS",
		"Failed with result 'exit-code'.", "Scheduled restart job", "Start request repeated too quickly.",
		"Failed to start Shapebox node.", "Deactivated successfully.", "Stopped Shapebox node.",
		"Stopping Shapebox node.", "Suppressed 8 messages", "Dropped 30 messages", "Missed 2 messages", "OOM killer",
	} {
		for _, i := range []int{1, 2} {
			w, rows := healthJournalFixture()
			rows[i]["MESSAGE"] = msg
			if !errors.Is(w.verify(encodeHealthJournal(t, rows)), ErrRecoveryRequired) {
				t.Errorf("accepted %q at row %d", msg, i)
			}
		}
	}
}

func TestUpgradeHealthJournalEncoding(t *testing.T) {
	w, rows := healthJournalFixture()
	raw := encodeHealthJournal(t, rows)
	change := func(value string) []byte {
		return bytes.Replace(raw, []byte(`"MESSAGE":"agent running"`), []byte(value), 1)
	}
	for name, bad := range map[string][]byte{
		"missing":           change(`"OTHER":"agent running"`),
		"duplicate":         change(`"MESSAGE":"panic: lost","MESSAGE":"agent running"`),
		"escaped_duplicate": change(`"MESS\u0041GE":"panic: lost","MESSAGE":"agent running"`),
		"binary":            change(`"MESSAGE":[65]`),
		"metadata_number":   change(`"MESSAGE":"ok","EXTRA":1`),
		"metadata_bool":     change(`"MESSAGE":"ok","EXTRA":true`),
		"metadata_null":     change(`"MESSAGE":"ok","EXTRA":null`),
		"metadata_object":   change(`"MESSAGE":"ok","EXTRA":{}`),
		"oversize_padding":  append(bytes.Repeat([]byte{' '}, nodeJournalMaxLine), raw...),
		"null":              change(`"MESSAGE":null`),
		"invalid_utf8":      change("\"MESSAGE\":\"\xff\""),
		"truncated_json":    raw[:len(raw)-4],
		"trailing_object":   change(`"MESSAGE":"agent running"}{"MESSAGE":"extra"`),
		"large_row":         change(`"MESSAGE":"` + strings.Repeat("x", 65536) + `"`),
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(w.verify(bad), ErrRecoveryRequired) {
				t.Fatal("accepted malformed journal")
			}
			if got, err := w.verifiedModernJournal(bad); err != ErrRecoveryRequired || got != "" {
				t.Fatal("modern capture retained malformed input")
			}
		})
	}
}

// Put the cursor first in every fixture row, including the anchor.
func cursorFirstJournal(t *testing.T, rows []map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, row := range rows {
		rest := maps.Clone(row)
		delete(rest, "__CURSOR")
		fmt.Fprintf(&out, `{"__CURSOR":%q,`, row["__CURSOR"])
		out.Write(encodeHealthJournal(t, []map[string]string{rest})[1:])
	}
	return out.Bytes()
}

func TestModernJournalFields(t *testing.T) {
	w, rows := healthJournalFixture()
	// These rows may exchange positions without violating monotonicity.
	rows[2]["__MONOTONIC_TIMESTAMP"] = rows[3]["__MONOTONIC_TIMESTAMP"]
	rows[2]["EXTRA"] = "opaque <value> & quote \""
	ordered := encodeHealthJournal(t, rows)
	raw := cursorFirstJournal(t, rows)
	if bytes.Equal(raw, ordered) || anchorDigest(raw) != anchorDigest(ordered) {
		t.Fatal("expected independently ordered fields for the same anchor")
	}
	capture := func(input []byte) string {
		t.Helper()
		got, err := w.verifiedModernJournal(input)
		if err != nil || w.verify([]byte(got)) != nil {
			t.Fatal("valid modern window refused")
		}
		return got
	}
	want := string(ordered)
	if capture(raw) != want || capture(ordered) != want {
		t.Fatal("journal capture changed field values or depended on field order")
	}
	extra := maps.Clone(rows[3])
	extra["__CURSOR"] = healthJournalCursor(5)
	changed := maps.Clone(rows[2])
	changed["EXTRA"] += "!"
	for name, different := range map[string][]map[string]string{
		"missing":   rows[:3],
		"extra":     append(rows, extra),
		"reordered": {rows[0], rows[1], rows[3], rows[2]},
		"metadata":  {rows[0], rows[1], changed, rows[3]},
	} {
		if capture(cursorFirstJournal(t, different)) == want {
			t.Errorf("lost %s journal difference", name)
		}
	}
}

func TestModernJournalEncodedLimits(t *testing.T) {
	// Each '<' fits in one byte in journalctl output and six in the
	// retained encoding. Exercise the output line and stream bounds.
	for _, tc := range []struct{ count, size int }{{1, 11000}, {18, 10000}} {
		w, rows := healthJournalFixture()
		var raw bytes.Buffer
		raw.Write(encodeHealthJournal(t, rows[:2]))
		enc := json.NewEncoder(&raw)
		enc.SetEscapeHTML(false)
		rows[2]["MESSAGE"] = strings.Repeat("<", tc.size)
		for i := range tc.count {
			rows[2]["__CURSOR"] = healthJournalCursor(3 + i)
			if err := enc.Encode(rows[2]); err != nil {
				t.Fatal(err)
			}
		}
		if w.verify(raw.Bytes()) != nil {
			t.Fatal("invalid input fixture")
		}
		if got, err := w.verifiedModernJournal(raw.Bytes()); err != ErrRecoveryRequired || got != "" {
			t.Fatal("retained oversized encoded evidence")
		}
	}
}

func TestUpgradeHealthJournalManagerMetadata(t *testing.T) {
	w, rows := healthJournalFixture()
	rows[0]["JOB_TYPE"] = "stop"
	rows[0]["JOB_RESULT"] = "failed"
	rows[1]["JOB_TYPE"] = "start"
	rows[1]["JOB_RESULT"] = "done"
	rows[1]["INVOCATION_ID"] = w.invocation
	if err := w.verify(encodeHealthJournal(t, rows)); err != nil {
		t.Fatal("prior job result must not taint new invocation", err)
	}
	for name, fields := range map[string]map[string]string{
		"malformed_id": {"MESSAGE_ID": "invalid"},
		"stop":         {"JOB_TYPE": "stop"},
		"failed":       {"JOB_RESULT": "failed"},
		"unit_failure": {"MESSAGE_ID": "d9b373ed55a64feb8242e02dbe79a49c"},
		"process_exit": {"MESSAGE_ID": "98e322203f7a4ed290d09fe03c09fe15"},
	} {
		t.Run(name, func(t *testing.T) {
			w, rows := healthJournalFixture()
			for k, v := range fields {
				rows[1][k] = v
			}
			if !errors.Is(w.verify(encodeHealthJournal(t, rows)), ErrRecoveryRequired) {
				t.Fatal("accepted contrary manager metadata")
			}
		})
	}
}

func TestUpgradeHealthJournalAnchor(t *testing.T) {
	w, rows := healthJournalFixture()
	raw := encodeHealthJournal(t, rows[:1])
	if cursor, err := nodeJournalAnchor(raw, w.bootID, w.from); err != nil || cursor != w.cursor {
		t.Fatal("expected prior invocation cursor", err)
	}
	for name, bad := range map[string][]byte{
		"incomplete": raw[:len(raw)-1],
		"multiple":   encodeHealthJournal(t, rows[:2]),
		"space":      bytes.Replace(raw, []byte(w.cursor), []byte("cursor with spaces"), 1),
		"oversize":   bytes.Replace(raw, []byte(w.cursor), bytes.Repeat([]byte("x"), 2049), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if cursor, err := nodeJournalAnchor(bad, w.bootID, w.from); cursor != "" || !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("accepted invalid retained cursor")
			}
		})
	}
}

func TestUpgradeHealthJournalRepeatedStart(t *testing.T) {
	w, rows := healthJournalFixture()
	second := map[string]string{
		"__CURSOR": healthJournalCursor(5), "_BOOT_ID": rows[1]["_BOOT_ID"],
		"__MONOTONIC_TIMESTAMP": rows[3]["__MONOTONIC_TIMESTAMP"],
		"_PID":                  "1", "UNIT": nodeUnitName, "MESSAGE": "new invocation",
		"MESSAGE_ID": "39f53479d3a045ac8e11786248231fbf",
	}
	if err := w.verify(encodeHealthJournal(t, append(rows, second))); err != ErrRecoveryRequired {
		t.Fatal("accepted a second start")
	}
}

func TestUpgradeHealthJournalLegacy(t *testing.T) {
	const deferred = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
	for _, name := range []string{
		"stable", "boundary", "short", "one", "plain", "prefix", "suffix", "manager", "pid", "invocation", "duplicate", "late_failure", "lost_anchor",
	} {
		t.Run(name, func(t *testing.T) {
			w, rows := healthJournalFixture()
			rows[2]["MESSAGE"], rows[3]["MESSAGE"] = deferred, deferred
			switch name {
			case "boundary":
				rows[3]["__MONOTONIC_TIMESTAMP"] = "22000000"
			case "short":
				rows[3]["__MONOTONIC_TIMESTAMP"] = "21999999"
			case "one":
				rows = rows[:3]
			case "plain":
				rows[3]["MESSAGE"] = "Heartbeat accepted"
			case "prefix":
				rows[3]["MESSAGE"] = "Heartbeat accepted; qualification unavailable"
			case "suffix":
				rows[3]["MESSAGE"] += " extra"
			case "manager":
				rows[1]["MESSAGE"] = deferred
				rows[2]["MESSAGE"] = "agent running"
			case "pid":
				rows[3]["_PID"] = "424"
			case "invocation":
				rows[3]["_SYSTEMD_INVOCATION_ID"] = strings.Repeat("b", 32)
			case "duplicate":
				rows[3]["__CURSOR"] = rows[2]["__CURSOR"]
			case "late_failure":
				rows[3]["__MONOTONIC_TIMESTAMP"] = "22000000"
				_, extra := healthJournalFixture()
				extra[3]["__CURSOR"] = healthJournalCursor(5)
				extra[3]["MESSAGE"] = "node agent failed: stopped"
				rows = append(rows, extra[3])
			case "lost_anchor":
				rows = rows[1:]
			}
			raw := encodeHealthJournal(t, rows)
			err := w.verifyLegacy(raw)
			if name == "stable" || name == "boundary" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted invalid legacy heartbeat evidence")
			}
			if name == "plain" && w.verify(raw) != nil {
				t.Fatal("legacy heartbeat requirement affected forward review")
			}
		})
	}
}
