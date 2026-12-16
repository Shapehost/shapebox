//go:build integration

package nodeteardown

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"
)

// Exercise the actual candidate and authority supplied by the joint fixture.
// Recompute the outer hash for altered records to isolate the inner checks.
func checkPairedRecord(t *testing.T, candidate Plan, retained pairedPlanEvidence) {
	t.Helper()
	raw, err := encodePairedRecord(candidate, retained)
	if err != nil {
		t.Fatal("encode paired record", err)
	}
	digest := sha256.Sum256(raw)
	got, err := decodePairedRecord(raw, digest, retained)
	if err != nil || !reflect.DeepEqual(got, candidate) {
		t.Fatal("paired record changed the reviewed candidate", err)
	}
	if _, err := Decode(raw); err == nil {
		t.Fatal("ordinary teardown accepted a paired record")
	}
	canonical, err := Encode(candidate)
	if err != nil || len(raw) <= len(canonical) || !bytes.HasSuffix(raw, canonical) {
		t.Fatal("paired record lost canonical plan bytes")
	}
	header := raw[:len(raw)-len(canonical)]
	refuse := func(name string, data []byte, expected [32]byte, pins pairedPlanEvidence) {
		t.Helper()
		plan, err := decodePairedRecord(data, expected, pins)
		if err == nil || !reflect.DeepEqual(plan, Plan{}) {
			t.Fatal("paired record returned a plan or succeeded", name)
		}
	}
	wrong := digest
	wrong[0] ^= 1
	refuse("wrong digest", raw, wrong, retained)
	refuse("missing digest", raw, [32]byte{}, retained)
	for name, mutate := range map[string]func(*pairedPlanEvidence){
		"plan":                 func(e *pairedPlanEvidence) { e.binding.Plan[0] ^= 1 },
		"signature":            func(e *pairedPlanEvidence) { e.binding.Signature[0] ^= 1 },
		"install plan":         func(e *pairedPlanEvidence) { e.binding.PlanFile[0] ^= 1 },
		"intent":               func(e *pairedPlanEvidence) { e.binding.Intent[0] ^= 1 },
		"completion":           func(e *pairedPlanEvidence) { e.binding.Complete[0] ^= 1 },
		"DATA":                 func(e *pairedPlanEvidence) { e.binding.DataIdentity[0] ^= 1 },
		"request":              func(e *pairedPlanEvidence) { e.binding.Request[0] ^= 1 },
		"graph":                func(e *pairedPlanEvidence) { e.binding.Graph[0] ^= 1 },
		"response key":         func(e *pairedPlanEvidence) { e.binding.ResponseKey[0] ^= 1 },
		"inventory key":        func(e *pairedPlanEvidence) { e.authority.InventoryKey[0] ^= 1 },
		"second administrator": func(e *pairedPlanEvidence) { e.authority.SecondAdmin += "-other" },
		"successor":            func(e *pairedPlanEvidence) { e.authority.Successor.Hash[0] ^= 1 },
		"snapshot":             func(e *pairedPlanEvidence) { e.authority.Snapshot++ },
	} {
		changed := retained
		mutate(&changed)
		refuse(name, raw, digest, changed)
	}

	other := candidate
	other.Host.Hostname += "-other"
	other.Digest = other.digest()
	otherBytes, err := Encode(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(otherBytes); err != nil {
		t.Fatal("invalid substitution control", err)
	}
	if _, err := encodePairedRecord(other, retained); err == nil {
		t.Fatal("encoded another candidate under retained pins")
	}
	// A matching plan digest alone must not replace the independently
	// retained journal or workspace evidence.
	for name, pin := range map[string]*[32]byte{
		"plan file":  &retained.binding.PlanFile,
		"intent":     &retained.binding.Intent,
		"completion": &retained.binding.Complete,
		"request":    &retained.binding.Request,
		"graph":      &retained.binding.Graph,
	} {
		(*pin)[0] ^= 1
		_, err := encodePairedRecord(candidate, retained)
		(*pin)[0] ^= 1
		if err == nil {
			t.Fatal("paired record accepted mismatched candidate", name)
		}
	}
	domain := bytes.Clone(raw)
	domain[0] ^= 1
	altered := bytes.Clone(raw)
	altered[len(header)-1] ^= 1
	for name, data := range map[string][]byte{
		"empty":               nil,
		"bare plan":           canonical,
		"short header":        header[:len(header)-1],
		"no plan":             header,
		"short plan":          raw[:len(raw)-1],
		"changed domain":      domain,
		"changed header":      altered,
		"trailing whitespace": append(bytes.Clone(raw), '\n'),
		"substituted plan":    append(bytes.Clone(header), otherBytes...),
	} {
		refuse(name, data, sha256.Sum256(data), retained)
	}
}
