// Package execidentity defines explicitly expiring execution request identities.
package execidentity

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const AdmissionWindow = 5 * time.Minute
const RetentionWindow = 30 * time.Minute
const FutureSkew = 30 * time.Second

var pattern = regexp.MustCompile(`^exec-v2-([0-9]{10})-([0-9a-f]{32}|[0-9a-f]{64})$`)

// Parse returns zero for a legacy identity; reserved malformed v2 names fail.
func Parse(value string) (int64, error) {
	if !strings.HasPrefix(value, "exec-v2-") {
		return 0, nil
	}
	m := pattern.FindStringSubmatch(value)
	if m == nil {
		return 0, errors.New("invalid expiring exec identity")
	}
	n, e := strconv.ParseInt(m[1], 10, 64)
	if e != nil || n < 1577836800 || n >= 4102444800 {
		return 0, errors.New("invalid exec identity time")
	}
	return n, nil
}
func ValidAt(issued, floor int64, now time.Time, admit bool) bool {
	if issued <= floor || time.Unix(issued, 0).After(now.Add(FutureSkew)) {
		return false
	}
	window := RetentionWindow
	if admit {
		window = AdmissionWindow
	}
	return now.Before(time.Unix(issued, 0).Add(window))
}
func Floor(now time.Time, old int64) int64 {
	n := now.Add(-RetentionWindow).Unix()
	if n < old {
		return old
	}
	return n
}
