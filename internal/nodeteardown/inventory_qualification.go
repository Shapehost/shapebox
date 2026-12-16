package nodeteardown

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"unicode/utf8"
)

// Independent pins for a historical qualification. The review challenge and
// export signing key do not select a qualification or an execution key.
type inventoryQualification struct {
	QualificationChallengeID, ExecutionPublicKey string
}

func inventoryKeyPresent(key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && [ed25519.PublicKeySize]byte(key) != [ed25519.PublicKeySize]byte{}
}

func inventoryPublicKeyValid(key string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && inventoryKeyPresent(b) && base64.RawURLEncoding.EncodeToString(b) == key
}

func (q inventoryQualification) valid() bool {
	return inventoryID.MatchString(q.QualificationChallengeID) && inventoryPublicKeyValid(q.ExecutionPublicKey)
}

// Match the one-use review binding even when every owner is identified
// by journals and there is no witness to challenge.
func (a inventoryAuthority) independentKeys() bool {
	return a.Qualification.valid() && inventoryKeyPresent(a.PublicKey) &&
		a.Qualification.ExecutionPublicKey != base64.RawURLEncoding.EncodeToString(a.PublicKey)
}

// Only internal walk inputs. The export never selects these keys.
type inventoryWalkKeys struct {
	inventoryQualification
	inventoryKey, witnessKey, revalidationKey, pairedRefreshKey string
}

// Check the independently selected execution key against the installed trust
// file. Either the active key or one retained verifier may have signed the
// historical grant. Reject ambiguous fields, including duplicate JSON names.
func (q inventoryWalkKeys) trustedBy(raw []byte, node string) bool {
	if !q.valid() || !inventoryPublicKeyValid(q.inventoryKey) ||
		q.witnessKey != "" && (!inventoryPublicKeyValid(q.witnessKey) || q.witnessKey == q.inventoryKey) ||
		q.revalidationKey != "" && (!inventoryPublicKeyValid(q.revalidationKey) || q.witnessKey == "" || q.revalidationKey == q.inventoryKey || q.revalidationKey == q.witnessKey) ||
		q.pairedRefreshKey != "" && (!inventoryPublicKeyValid(q.pairedRefreshKey) || q.witnessKey != "" || q.revalidationKey != "" || q.pairedRefreshKey == q.inventoryKey) ||
		!nodeID.MatchString(node) || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	var id, active string
	var retired []string
	fields := map[string]bool{}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok || fields[name] {
			return false
		}
		fields[name] = true
		switch name {
		case "node_id":
			err = d.Decode(&id)
		case "public_key":
			err = d.Decode(&active)
		case "retired_public_keys":
			err = d.Decode(&retired)
			if retired == nil || len(retired) > 4 {
				return false
			}
		default:
			return false
		}
		if err != nil {
			return false
		}
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') || d.Decode(&struct{}{}) != io.EOF || id != node {
		return false
	}
	keys := map[string]bool{}
	for _, key := range append(retired, active) {
		// Even an unselected active or retained verifier belongs to the
		// execution authority and cannot serve as a review key.
		if !inventoryPublicKeyValid(key) || keys[key] || key == q.inventoryKey || key == q.witnessKey || key == q.revalidationKey || key == q.pairedRefreshKey {
			return false
		}
		keys[key] = true
	}
	return keys[q.ExecutionPublicKey]
}
