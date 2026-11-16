package labidentity

import "testing"

func TestPinnedPairs(t *testing.T) {
	pairs := map[string]string{"agents-cloud-m0-01": "7d884427-4524-4109-a73b-fc847229a72d", "agents-cloud-m0-02": "cb9d447f-5fc1-4e42-9358-4db0d7925d83"}
	for host, uuid := range pairs {
		if !Valid(host, uuid) {
			t.Fatal("reviewed pair refused")
		}
		for other, otherUUID := range pairs {
			if other != host && Valid(host, otherUUID) {
				t.Fatal("swapped pair accepted")
			}
		}
		if Valid(host+".example", uuid) || Valid("unknown", uuid) || Valid(host, "") {
			t.Fatal("unreviewed identity accepted")
		}
	}
}
