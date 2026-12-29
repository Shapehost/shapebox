package cprecovery

import (
	"slices"
	"strings"
)

// Leave room in the 64 KiB custody document for all other identity fields.
// Never discard an older exclusion to make room for a new one.
const maxExcludedSigners = 256

func validExclusions(list string) bool {
	if list == "" {
		return true
	}
	if len(list) > maxExcludedSigners*65-1 {
		return false
	}
	previous := ""
	for digest := range strings.SplitSeq(list, ",") {
		if !hex64.MatchString(digest) || digest <= previous {
			return false
		}
		previous = digest
	}
	return true
}

func excludesSPKI(list, digest string) bool {
	if list == "" || digest == "" {
		return false
	}
	for entry := range strings.SplitSeq(list, ",") {
		if entry == digest {
			return true
		}
	}
	return false
}

// A fenced receipt keeps the previous installation's history in source_keys.
// A takeover carries it directly in keys. Compare SPKIs across authority roles.
func (r Receipt) excludedSigners() (string, error) {
	list := r.Keys.ExcludedSignerSPKIs
	if r.SourceKeys != nil {
		if list != "" {
			return "", errStartup
		}
		list = r.SourceKeys.ExcludedSignerSPKIs
	}
	if !validExclusions(list) {
		return "", errStartup
	}
	if r.SourceKeys == nil || r.SourceExecutionKey != SourceExecutionKeyCompromised || r.SourceKeys.ExecutionSigningPublicKey == "" {
		return list, nil
	}
	digest := executionSPKI(r.SourceKeys.ExecutionSigningPublicKey)
	if digest == "" {
		return "", errStartup
	}
	if list == "" {
		return digest, nil
	}
	entries := strings.Split(list, ",")
	if len(entries) >= maxExcludedSigners {
		return "", errStartup
	}
	i, found := slices.BinarySearch(entries, digest)
	if found {
		return "", errStartup
	}
	return strings.Join(slices.Insert(entries, i, digest), ","), nil
}

func (k KeyIdentity) acceptsExclusions(list string) bool {
	if list == "" {
		return true
	}
	if !validExclusions(list) || excludesSPKI(list, k.NodeCASPKISHA256) || excludesSPKI(list, k.VerifyCASPKISHA256) {
		return false
	}
	for key := range strings.SplitSeq(k.ExecutionSigningPublicKey+","+k.RetiredExecutionKeys, ",") {
		if key != "" {
			digest := executionSPKI(key)
			if digest == "" || excludesSPKI(list, digest) {
				return false
			}
		}
	}
	return true
}
