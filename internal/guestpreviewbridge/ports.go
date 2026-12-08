package guestpreviewbridge

import (
	"github.com/shapehost/shapebox/internal/guestpreview"
	"strconv"
	"strings"
)

// ParsePorts accepts only an explicit canonical declaration; omission enables nothing.
func ParsePorts(raw string) ([]uint16, error) {
	parts := strings.Split(raw, ",")
	if len(parts) > 8 {
		return nil, guestpreview.ErrInvalid
	}
	out := make([]uint16, 0, len(parts))
	for _, s := range parts {
		v, e := strconv.ParseUint(s, 10, 16)
		if e != nil || v == 0 || strconv.FormatUint(v, 10) != s || (len(out) > 0 && uint16(v) <= out[len(out)-1]) {
			return nil, guestpreview.ErrInvalid
		}
		out = append(out, uint16(v))
	}
	return out, nil
}
