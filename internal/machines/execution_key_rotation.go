package machines

import (
	"database/sql"
	"encoding/base64"
	"sort"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// MaxRetiredExecutionKeys bounds verification-only predecessors so a rotation
// window cannot grow into an unbounded trust list.
const MaxRetiredExecutionKeys = 4

// NewStoreWithExecutionKeys returns a store that signs fresh grants only with
// signer and additionally accepts retired public keys when it re-verifies a
// grant it retained earlier (terminal completion, repair and historical launch
// authority checks). Without this, every in-flight retained-grant record fails
// closed after the execution signing key is replaced, stranding recovery,
// disposal and cleanup operations that were admitted before the rotation.
//
// Retired keys must come from a scheduled rotation. A key replaced because of
// suspected compromise must not be listed: its records then fail closed and
// require explicit operator recovery.
func NewStoreWithExecutionKeys(db *sql.DB, signer *executiongrant.Signer, retired []string) (*Store, error) {
	if signer == nil && len(retired) > 0 {
		return nil, ErrInvalid
	}
	keys, e := retiredExecutionKeys(signer, retired)
	if e != nil {
		return nil, e
	}
	return &Store{db: db, signer: signer, retiredExecutionKeys: keys}, nil
}

func retiredExecutionKeys(signer *executiongrant.Signer, retired []string) ([]string, error) {
	if len(retired) > MaxRetiredExecutionKeys {
		return nil, ErrInvalid
	}
	current := signer.PublicKey()
	seen := map[string]bool{}
	var keys []string
	for _, key := range retired {
		raw, e := base64.RawURLEncoding.DecodeString(key)
		if e != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != key || key == current || seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys, nil
}

// retainedGrantKeys lists the current signer key first, then retired
// verification-only keys. It is used only for grants read back from CP-owned
// immutable issuance ledgers, never for authorizing new execution.
func (s *Store) retainedGrantKeys() []string {
	current := s.signer.PublicKey()
	if current == "" {
		return nil
	}
	return append([]string{current}, s.retiredExecutionKeys...)
}

// verifyRetainedGrant reports whether valid accepts a retained grant under the
// current or a configured retired execution key.
func (s *Store) verifyRetainedGrant(valid func(publicKey string) bool) bool {
	for _, key := range s.retainedGrantKeys() {
		if valid(key) {
			return true
		}
	}
	return false
}
