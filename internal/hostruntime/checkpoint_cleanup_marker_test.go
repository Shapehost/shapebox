package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCleanupMarker(t *testing.T) {
	target := cleanupInspectionTargetFixture(t)
	want := cleanupHold{TargetSHA256: snapshotHash(target), Challenge: strings.Repeat("ab", 16)}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeCleanupHold(raw, target); err != nil || got != want {
		t.Fatal("canonical marker rejected", err)
	}

	canonical := string(raw)
	for _, tc := range []struct{ name, body string }{
		{"foreign_target", strings.Replace(canonical, want.TargetSHA256, strings.Repeat("f", 64), 1)},
		{"duplicate_challenge", `{"Challenge":"discarded",` + canonical[1:]},
		{"duplicate_target", `{"TargetSHA256":"discarded",` + canonical[1:]},
		{"case_alias", strings.Replace(canonical, "Challenge", "challenge", 1)},
		{"uppercase_nonce", strings.Replace(canonical, want.Challenge, strings.ToUpper(want.Challenge), 1)},
		{"short_nonce", strings.Replace(canonical, want.Challenge, want.Challenge[:31], 1)},
		{"missing_nonce", `{"TargetSHA256":"` + want.TargetSHA256 + `"}`},
		{"missing_target", `{"Challenge":"` + want.Challenge + `"}`},
		{"unknown_field", `{"other":false,` + canonical[1:]},
		{"trailing_json", canonical + "{}"},
		{"trailing_space", canonical + " "},
		{"reordered", `{"Challenge":"` + want.Challenge + `","TargetSHA256":"` + want.TargetSHA256 + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeCleanupHold([]byte(tc.body), target)
			if err == nil || got != (cleanupHold{}) {
				t.Fatal("invalid marker admitted or partially returned", err)
			}
		})
	}
}
