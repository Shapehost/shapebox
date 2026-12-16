package nodeteardown

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestPairedQualificationTrust(t *testing.T) {
	key := func(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	q := inventoryWalkKeys{inventoryQualification: inventoryQualification{QualificationChallengeID: strings.Repeat("a", 32), ExecutionPublicKey: key(1)}, inventoryKey: key(3)}
	active := fmt.Sprintf(`{"node_id":"node","public_key":%q}`, key(1))
	retired := fmt.Sprintf(`{"node_id":"node","public_key":%q,"retired_public_keys":[%q]}`, key(2), key(1))
	for name, doc := range map[string]string{"active": active, "retired": retired} {
		if !q.trustedBy([]byte(doc), "node") {
			t.Fatal(name)
		}
	}
	for name, doc := range map[string]string{
		"zero active":       strings.Replace(retired, key(2), key(0), 1),
		"zero retired":      strings.Replace(retired, key(1), key(0), 1),
		"wrong node":        strings.Replace(active, `"node"`, `"other"`, 1),
		"unknown key":       strings.Replace(active, key(1), key(2), 1),
		"duplicated active": strings.Replace(retired, key(2), key(1), 1),
		"bad predecessor":   strings.Replace(retired, key(2), "bad", 1),
		"missing active":    fmt.Sprintf(`{"node_id":"node","retired_public_keys":[%q]}`, key(1)),
		"too many retired":  fmt.Sprintf(`{"node_id":"node","public_key":%q,"retired_public_keys":[%q,%q,%q,%q,%q]}`, key(1), key(2), key(3), key(4), key(5), key(6)),
		"null list":         active[:len(active)-1] + `,"retired_public_keys":null}`,
		"duplicate name":    `{"node_id":"other",` + active[1:],
		"case alias":        strings.Replace(active, "public_key", "Public_Key", 1),
		"unknown field":     `{"version":1,` + active[1:],
		"trailing":          active + active,
	} {
		if q.trustedBy([]byte(doc), "node") {
			t.Fatal(name)
		}
	}
	rotated := fmt.Sprintf(`{"node_id":"node","public_key":%q,"retired_public_keys":[%q,%q]}`, key(2), key(1), key(4))
	for _, tc := range []struct {
		name, inventory, witness string
		accept                   bool
	}{
		{"separate keys", key(3), key(5), true},
		{"zero signer", key(0), key(5), false},
		{"zero witness", key(3), key(0), false},
		{"missing signer", "", key(5), false},
		{"inventory active", key(2), "", false},
		{"inventory other retired", key(4), key(5), false},
		{"witness active", key(3), key(2), false},
		{"witness other retired", key(3), key(4), false},
		{"shared reviewer", key(3), key(3), false},
	} {
		k := q
		k.inventoryKey, k.witnessKey = tc.inventory, tc.witness
		if k.trustedBy([]byte(rotated), "node") != tc.accept {
			t.Fatal(tc.name)
		}
	}
	for _, b := range []byte{0, 1, 2, 3, 4, 5, 6} {
		k := q
		k.witnessKey, k.revalidationKey = key(5), key(b)
		if k.trustedBy([]byte(rotated), "node") != (b == 6) {
			t.Fatalf("revalidation key %d", b)
		}
	}
	q.QualificationChallengeID = ""
	if q.trustedBy([]byte(active), "node") {
		t.Fatal("missing challenge")
	}
}
