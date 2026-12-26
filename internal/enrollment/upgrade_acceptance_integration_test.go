//go:build integration

package enrollment

import (
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHeartbeatAcceptance(t *testing.T) {
	s, db, ctx, _, _, identity := enrolled(t)
	cert := leaf(t, identity)
	if _, err := s.Heartbeat(ctx, cert, 1, qualificationCaps(qualificationDigest())); err != nil {
		t.Fatal(err)
	}
	// The stopped identity persisted six attempts. Only one reached the
	// control plane, so the first post-start sequence need not be two.
	want := upgradeHeartbeatExpectation{
		node: identity.NodeID, certificate: sha256.Sum256(cert.Raw), expires: cert.NotAfter,
		sequence: 7, generation: strings.Repeat("a", 64),
		pending: upgradegrant.Pending{Authorization: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64)},
	}
	pair, err := json.Marshal(want.pending)
	if err != nil {
		t.Fatal(err)
	}
	caps := `{"host_generation_sha256":"` + want.generation + `","service_upgrade":` + string(pair) + `,"other":true}`
	terminal := strings.Replace(caps, `},"other"`, `,"receipt_sha256":"`+strings.Repeat("d", 64)+`","outcome":"completed"},"other"`, 1)
	snapshot := func(t *testing.T) string {
		t.Helper()
		var value string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(to_jsonb(n),
 (SELECT count(*) FROM audit_events))::text FROM nodes n WHERE id=$1`, identity.NodeID).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	refuse := func(t *testing.T, seq int64, raw string, expected upgradeHeartbeatExpectation) {
		t.Helper()
		before := snapshot(t)
		got, err := s.acceptUpgradeHeartbeat(ctx, cert, seq, []byte(raw), expected)
		if err == nil || !reflect.DeepEqual(got, Node{}) {
			t.Fatal("released unverified heartbeat", err)
		}
		if snapshot(t) != before {
			t.Fatal("refusal changed node or audit history")
		}
	}
	for _, name := range []string{
		"stale", "certificate", "node", "expiry", "sequence", "plan", "authorization", "generation",
		"duplicate_capability", "duplicate_generation", "duplicate_pending", "missing_pending", "terminal", "generation_alias", "pending_alias", "duplicate_other",
	} {
		t.Run(name, func(t *testing.T) {
			expected, seq, raw := want, want.sequence, caps
			switch name {
			case "stale":
				expected.sequence, seq = 1, 1
			case "certificate":
				expected.certificate[0] ^= 1
			case "node":
				expected.node = strings.Repeat("f", 32)
			case "expiry":
				expected.expires = expected.expires.Add(time.Second)
			case "sequence":
				seq++
			case "plan":
				expected.pending.Plan = strings.Repeat("d", 64)
			case "authorization":
				expected.pending.Authorization = strings.Repeat("d", 64)
			case "generation":
				expected.generation = strings.Repeat("e", 64)
			case "duplicate_capability":
				raw = `{"service_upgrade":null,` + caps[1:]
			case "duplicate_generation":
				raw = `{"host_generation_sha256":null,` + caps[1:]
			case "duplicate_pending":
				raw = strings.Replace(caps, `"plan_sha256":`, `"plan_sha256":null,"plan_sha256":`, 1)
			case "generation_alias":
				raw = `{"HostGenerationSHA256":null,` + caps[1:]
			case "pending_alias":
				raw = `{"service-upgrade":null,` + caps[1:]
			case "duplicate_other":
				raw = `{"extra":{"v":1,"v":2},` + caps[1:]
			case "missing_pending":
				raw = string(qualificationCaps(want.generation))
			case "terminal":
				raw = terminal
			}
			refuse(t, seq, raw, expected)
		})
	}
	t.Run("commit_failure", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, `CREATE FUNCTION refuse_upgrade_commit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'fixture refused commit'; END $$;
CREATE CONSTRAINT TRIGGER refuse_upgrade_commit AFTER UPDATE ON nodes
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_upgrade_commit()`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := db.ExecContext(ctx, "DROP TRIGGER refuse_upgrade_commit ON nodes"); err != nil {
				t.Fatal(err)
			}
		}()
		refuse(t, want.sequence, caps, want)
	})
	t.Run("exact_gap", func(t *testing.T) {
		got, err := s.acceptUpgradeHeartbeat(ctx, cert, want.sequence, []byte(caps), want)
		if err != nil || got.ID != want.node || got.State != "Validating" || got.Sequence != want.sequence ||
			got.LastHeartbeat == nil || !got.ExpiresAt.Equal(want.expires) {
			t.Fatal("missing committed acceptance", err)
		}
		var exact bool
		err = db.QueryRowContext(ctx, `SELECT last_sequence=$2 AND last_heartbeat_at=$3
 AND reported_generation=$4 AND capabilities=$5::jsonb AND capabilities=$6::jsonb
 AND cert_fingerprint=$7 FROM nodes WHERE id=$1`, got.ID, got.Sequence, *got.LastHeartbeat, want.generation, caps, string(got.Capabilities), want.certificate[:]).Scan(&exact)
		if err != nil || !exact {
			t.Fatal("acceptance differs from committed heartbeat", err)
		}
		refuse(t, want.sequence, caps, want)
	})
	rotated, err := s.Rotate(ctx, cert, "upgrade-rotation", csr(t))
	if err != nil {
		t.Fatal(err)
	}
	want.sequence++
	t.Run("overlap", func(t *testing.T) {
		refuse(t, want.sequence, caps, want)
	})
	t.Run("ordinary_overlap", func(t *testing.T) {
		if _, err := s.Heartbeat(ctx, cert, want.sequence, []byte(terminal)); err != nil {
			t.Fatal("ordinary heartbeat lost overlap compatibility", err)
		}
	})
	cert = leaf(t, rotated)
	want.certificate, want.expires = sha256.Sum256(cert.Raw), cert.NotAfter
	want.sequence++
	if err := s.Revoke(ctx, "admin", identity.NodeID); err != nil {
		t.Fatal(err)
	}
	t.Run("revoked", func(t *testing.T) {
		refuse(t, want.sequence, caps, want)
	})
}
