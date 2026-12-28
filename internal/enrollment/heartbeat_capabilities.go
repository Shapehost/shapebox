package enrollment

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
)

// Reject ambiguous reports before a map or JSONB collapses duplicate
// names. An alias for host_stack must not look like a legacy omission.
func heartbeatCapabilities(raw []byte) (map[string]jsontext.Value, bool) {
	var fields map[string]jsontext.Value
	if !jsontext.Value(raw).IsValid() || jsonv2.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	for name := range fields {
		if name != "host_stack" && strings.EqualFold(strings.ReplaceAll(strings.ReplaceAll(name, "_", ""), "-", ""), "hoststack") {
			return nil, false
		}
	}
	return fields, true
}
