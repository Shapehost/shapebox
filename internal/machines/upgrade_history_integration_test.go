//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Use unsigned, synthetic envelopes. The loader only projects database
// records. serviceinstall must still authenticate the entire result.
func TestUpgradeHistoryRead(t *testing.T) {
	db, ctx := machinesDatabase(t)
	node, admin, policy := strings.Repeat("b", 32), strings.Repeat("a", 32), strings.Repeat("c", 32)
	install, key := upgradeHistoryHash([]byte("install")), upgradeHistoryHash([]byte("key"))
	generation, manifest := upgradeHistoryHash([]byte("generation")), upgradeHistoryHash([]byte("manifest"))
	parent := upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00" + node + install))
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'admin@example.test','unused',true)`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','serial',sha256('node'),now(),now()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('c',32),repeat('a',32),repeat('d',32),'lab','{}',repeat('e',64))`,
		`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES(repeat('b',32),sha256('install'),sha256('key'),
 sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to(repeat('b',32)||encode(sha256('install'),'hex'),'UTF8')))`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	read := func(want []string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		got, err := readUpgradeHistory(ctx, tx, node, install, key)
		if err != nil || got == nil || !slices.Equal(got, want) {
			t.Fatal("history", len(got), err)
		}
		for _, scope := range [][3]string{{node, install, manifest}, {node, generation, key}, {admin, install, key}} {
			if got, err := readUpgradeHistory(ctx, tx, scope[0], scope[1], scope[2]); got != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("scope", err)
			}
		}
		if got, err := readUpgradeHistory(ctx, tx, "", install, key); got != nil || !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid id", err)
		}
	}
	read([]string{})
	appendRow := func(t *testing.T, n int, mutation string) string {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		id := fmt.Sprintf("%032x", n)
		request := upgradeHistoryHash([]byte(id))
		envelope := fmt.Sprintf(`{"payload":{"id":"%s","key_id":"%s","node_id":"%s","generation_sha256":"%s","manifest_sha256":"%s","policy_id":"%s","issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:30:00Z"},"signature":"fixture"}`, id, key, node, generation, manifest, policy)
		if mutation == "node" {
			envelope = strings.Replace(envelope, node, admin, 1)
		}
		if mutation == "key" {
			envelope = strings.Replace(envelope, key, manifest, 1)
		}
		if mutation == "generation" {
			envelope = strings.Replace(envelope, generation, manifest, 1)
		}
		if mutation == "expiry" {
			envelope = strings.Replace(envelope, "00:30:00", "00:29:00", 1)
		}
		switch mutation {
		case "duplicate payload":
			envelope = strings.Replace(envelope, `{"payload":`, `{"payload":{"node_id":"foreign"},"payload":`, 1)
		case "duplicate projection":
			envelope = strings.Replace(envelope, `"node_id":`, `"node_id":"foreign","node_id":`, 1)
		case "case alias":
			envelope = strings.Replace(envelope, `"node_id":`, `"NODE_ID":`, 1)
		case "null projection":
			envelope = strings.Replace(envelope, `},"signature":`, `,"node_id":null},"signature":`, 1)
		}
		raw := fmt.Sprintf(`{"sequence":%d,"parent_sha256":"%s","admin_id":"%s","request_key_sha256":"%s","authorization":%s}`, n, parent, admin, request, envelope)
		switch mutation {
		case "sequence":
			raw = strings.Replace(raw, `"sequence":2`, `"sequence":1`, 1)
		case "parent":
			raw = strings.Replace(raw, parent, manifest, 1)
		case "request":
			raw = strings.Replace(raw, request, generation, 1)
		case "extra bytes":
			raw += "\n"
		case "envelope":
			envelope = strings.Replace(envelope, "fixture", "changed", 1)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,sequence+1,$1,repeat('a',32),
 decode($2,'hex'),sha256('inputs'),head_sha256,$3,$4,sha256($4),
 sha256('generation'),sha256('manifest'),repeat('c',32),'2026-01-01 00:00Z','2026-01-01 00:30Z'
 FROM node_upgrade_heads`, id, request, []byte(raw), []byte(envelope))
		if err != nil {
			t.Fatal(err)
		}
		if mutation != "missing outcome" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,sequence+1 FROM node_upgrade_heads`); err != nil {
				t.Fatal(err)
			}
		}
		if mutation != "stale head" {
			if _, err := tx.ExecContext(ctx, `UPDATE node_upgrade_heads h SET sequence=u.sequence,head_sha256=sha256(u.canonical_entry),
 canonical_bytes=h.canonical_bytes+octet_length(u.canonical_entry),last_issued_at=u.issued_at
 FROM node_service_upgrades u WHERE u.node_id=h.node_id AND u.install_receipt_sha256=h.install_receipt_sha256 AND u.sequence=h.sequence+1`); err != nil {
				t.Fatal(err)
			}
		}
		if mutation != "" {
			if got, err := readUpgradeHistory(ctx, tx, node, install, key); got != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("partial history escaped", len(got), err)
			}
			return ""
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		parent = upgradeHistoryHash([]byte(raw))
		return raw
	}
	first := appendRow(t, 1, "")
	read([]string{first})
	for _, mutation := range []string{"node", "key", "generation", "expiry", "sequence", "parent", "request", "extra bytes", "envelope", "missing outcome", "stale head", "duplicate payload", "duplicate projection", "case alias", "null projection"} {
		t.Run(mutation, func(t *testing.T) { appendRow(t, 2, mutation) })
	}
	second := appendRow(t, 2, "")
	read([]string{first, second})
}
