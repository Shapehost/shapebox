package d03teardown

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"time"
)

// ParentObservation is the existing private parent-observe schema: running
// containers, running services, normalized firewall hash and the quarantined
// lab01 VM UUID.
type ParentObservation struct {
	ObservedAt            string   `json:"observed_at"`
	Containers            []string `json:"containers"`
	Services              []string `json:"services"`
	FirewallSHA256        string   `json:"firewall_sha256"`
	FirewallNormalization string   `json:"firewall_normalization"`
	VMUUID                string   `json:"vm_uuid"`
}

type ParentComparison struct {
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	BeforeAt     string `json:"before_observed_at"`
	AfterAt      string `json:"after_observed_at"`
	Equal        bool   `json:"equal_except_observed_at"`
}

func decodeParent(raw []byte) (ParentObservation, time.Time, error) {
	var p ParentObservation
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, time.Time{}, err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return p, time.Time{}, errors.New("trailing parent observation data")
	}
	at, err := time.Parse(time.RFC3339Nano, p.ObservedAt)
	if err != nil {
		return p, at, errors.New("invalid observed_at")
	}
	if p.VMUUID != ParentQuarantinedVMUUID || !hexPin.MatchString(p.FirewallSHA256) || p.FirewallNormalization == "" || p.Containers == nil || len(p.Services) == 0 {
		return p, at, errors.New("parent observation is incomplete or names another quarantined VM")
	}
	if !sort.StringsAreSorted(p.Containers) || !sort.StringsAreSorted(p.Services) {
		return p, at, errors.New("parent observation lists must be sorted")
	}
	return p, at, nil
}

// CompareParent requires the after observation to be later and every field
// except observed_at to be identical.
func CompareParent(before, after []byte) (ParentComparison, error) {
	c := ParentComparison{BeforeSHA256: digest(before), AfterSHA256: digest(after)}
	b, bt, err := decodeParent(before)
	if err != nil {
		return c, fmt.Errorf("before: %w", err)
	}
	a, at, err := decodeParent(after)
	if err != nil {
		return c, fmt.Errorf("after: %w", err)
	}
	c.BeforeAt, c.AfterAt = b.ObservedAt, a.ObservedAt
	if !at.After(bt) {
		return c, errors.New("after observation is not later than before")
	}
	var diff []string
	if !reflect.DeepEqual(a.Containers, b.Containers) {
		diff = append(diff, "containers")
	}
	if !reflect.DeepEqual(a.Services, b.Services) {
		diff = append(diff, "services")
	}
	if a.FirewallSHA256 != b.FirewallSHA256 || a.FirewallNormalization != b.FirewallNormalization {
		diff = append(diff, "firewall")
	}
	if len(diff) > 0 {
		return c, fmt.Errorf("parent changed: %v", diff)
	}
	c.Equal = true
	return c, nil
}
