package hostruntime

import (
	"bytes"
	"encoding/json"
)

type cleanupHold struct {
	TargetSHA256 string
	Challenge    string
}

// writeExclusiveAt stores precisely the marshaled marker. Require those
// bytes at every read boundary, including the rechecks around inspection.
// Decoding alone would accept a second key that masks the first.
func decodeCleanupHold(raw []byte, target CleanupDamageTarget) (cleanupHold, error) {
	var hold cleanupHold
	if decode(raw, &hold) != nil || !operationPattern.MatchString(hold.Challenge) || !target.Valid() || hold.TargetSHA256 != snapshotHash(target) {
		return cleanupHold{}, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(hold)
	if err != nil || !bytes.Equal(raw, canonical) {
		return cleanupHold{}, ErrRecoveryRequired
	}
	return hold, nil
}
