package upgradegrant

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
)

// Callers bound the request or inventory echo. Check the entire document
// for duplicates, including members inside unrelated capabilities.
func upgradeCapabilityFields(raw []byte) (map[string]jsontext.Value, bool) {
	return upgradeFields(raw, "service_upgrade", "host_generation_sha256")
}

func upgradeFields(raw []byte, exact ...string) (map[string]jsontext.Value, bool) {
	var fields map[string]jsontext.Value
	if !jsontext.Value(raw).IsValid() || jsonv2.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	normalize := strings.NewReplacer("_", "", "-", "")
	for key := range fields {
		name := normalize.Replace(key)
		for _, required := range exact {
			if key != required && strings.EqualFold(name, normalize.Replace(required)) {
				return nil, false
			}
		}
	}
	return fields, true
}

// ParseTerminalCapabilities extracts a completed report, its generation and
// an owned copy of the exact service_upgrade value from a live heartbeat.
// Stored JSONB cannot establish the original bytes or absence of duplicates.
func ParseTerminalCapabilities(raw []byte) (Terminal, string, []byte, bool) {
	if len(raw) == 0 || len(raw) > 16<<10 {
		return Terminal{}, "", nil, false
	}
	fields, ok := upgradeCapabilityFields(raw)
	var generation string
	if !ok || jsonv2.Unmarshal(fields["host_generation_sha256"], &generation) != nil || !receiptDigest.MatchString(generation) {
		return Terminal{}, "", nil, false
	}
	body := fields["service_upgrade"]
	report, ok := ParseTerminal(body)
	if !ok {
		return Terminal{}, "", nil, false
	}
	return report, generation, body, true
}
