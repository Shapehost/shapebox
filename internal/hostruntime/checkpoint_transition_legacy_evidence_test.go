package hostruntime

import (
	"encoding/json"
	"os"
	"testing"
)

// This is the actual accepted generation of retained run13345. Historical
// qualification remains decodable; it is not retroactive transition authority.
func TestCheckpointTransitionRetainedLegacyEvidenceFailsClosed(t *testing.T) {
	raw, err := os.ReadFile("testdata/retained-13345-qualification-generation.json")
	if err != nil {
		t.Fatal(err)
	}
	var historical HostGeneration
	if err = json.Unmarshal(raw, &historical); err != nil {
		t.Fatal(err)
	}
	const original = "35dd3742e7826ad9ce1d349b3d87a4ec569a104686565121fbbaccd010c69c1b"
	if !historical.valid() || historical.hash() != original {
		t.Fatal("historical identity must remain valid and unchanged")
	}
	if historical.ResourceEnvelope != nil || transitionGenerationComplete(historical) {
		t.Fatal("legacy qualification cannot prove the required resource envelope")
	}
	// Missing evidence in either role is a refusal even for an otherwise complete
	// permitted helper pair. Never fill absent historical fields from the target.
	for _, role := range []string{"root", "qualification"} {
		t.Run(role, func(t *testing.T) {
			policy, evidence := transitionFixture()
			if role == "root" {
				evidence.Source.Root.ResourceEnvelope = nil
			} else {
				evidence.Source.Qualification.ResourceEnvelope = nil
			}
			transitionPins(&evidence)
			before, _ := json.Marshal(evidence)
			if evidence.Valid() || ValidateCheckpointTransitionDiff(policy, evidence) == nil {
				t.Fatal("missing source envelope accepted for transition")
			}
			after, _ := json.Marshal(evidence)
			if string(before) != string(after) || historical.hash() != original {
				t.Fatal("refusal modified historical evidence")
			}
		})
	}
}
