package resiliencedrill

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxRecordBytes bounds one evidence record. Large artifacts (logs, plan
// dumps) belong in restricted storage and are referenced by value here.
const MaxRecordBytes = 1 << 20

const maxObservationBytes = 16384

// Verdicts an installed run may record.
const (
	VerdictPassed  = "passed"
	VerdictFailed  = "failed"
	VerdictAborted = "aborted"
)

// NetworkPartition records the actual fault sequence separately from the
// sanitized fault_window artifact. Only the RST variant has a transition.
type NetworkPartition struct {
	Variant          string     `json:"variant"`
	PartialStartedAt *time.Time `json:"partial_started_at"`
}

// ObjectStoreOutage records the injection point and the instants when
// publication worker passes finished. An unknown count differs from zero.
type ObjectStoreOutage struct {
	Variant      string      `json:"variant"`
	StoredChunks *int        `json:"stored_chunks"`
	WorkerPasses []time.Time `json:"worker_passes"`
}

// Record is the sanitized evidence of one installed drill run. Observations
// map each required evidence key to a short sanitized value or a non-secret
// artifact identifier (for example a SHA-256 of a stored log).
type Record struct {
	Version           int                `json:"version"`
	DrillID           string             `json:"drill_id"`
	Revision          string             `json:"revision"`
	Environment       string             `json:"environment"`
	StartedAt         time.Time          `json:"started_at"`
	FaultInjectedAt   time.Time          `json:"fault_injected_at"`
	FaultClearedAt    time.Time          `json:"fault_cleared_at"`
	FinishedAt        time.Time          `json:"finished_at"`
	Partition         *NetworkPartition  `json:"partition,omitempty"`
	ObjectStoreOutage *ObjectStoreOutage `json:"object_store_outage,omitempty"`
	Observations      map[string]string  `json:"observations"`
	Verdict           string             `json:"verdict"`
	// Deviations lists every expected safe behaviour that did not hold. A
	// passed record has none.
	Deviations      []string `json:"deviations"`
	CleanupVerified bool     `json:"cleanup_verified"`
}

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

// secretPatterns reject values that look like credentials, private keys or
// access-bearing URLs. Records are tracked in Git; secrets never belong here.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s]+@`),
	regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|cookie)\s*[:=]`),
	regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/-]{8,}`),
	regexp.MustCompile(`(?i)[?&](x-amz-signature|x-amz-credential|signature|sig|token)=`),
}

var ErrInvalidRecord = errors.New("invalid resilience drill record")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidRecord, fmt.Sprintf(format, args...))
}

// DecodeRecord strictly decodes one bounded JSON record.
func DecodeRecord(r io.Reader) (Record, error) {
	var rec Record
	raw, e := io.ReadAll(io.LimitReader(r, MaxRecordBytes+1))
	if e != nil {
		return rec, e
	}
	if len(raw) > MaxRecordBytes {
		return rec, invalid("record exceeds %d bytes", MaxRecordBytes)
	}
	// Match field names exactly and reject duplicate members, including
	// repeated observations that would otherwise hide an earlier value.
	if e = json.Unmarshal(raw, &rec, json.RejectUnknownMembers(true)); e != nil {
		return Record{}, invalid("malformed JSON")
	}
	return rec, nil
}

// ValidateRecord checks a record against its drill definition. It proves the
// record is complete, ordered and free of obvious secrets; it cannot prove
// the observations are true.
func ValidateRecord(rec Record) error {
	if rec.Version != 1 {
		return invalid("unsupported version")
	}
	d, ok := Lookup(rec.DrillID)
	if !ok {
		return invalid("unknown drill")
	}
	if !revisionPattern.MatchString(rec.Revision) {
		return invalid("revision must be a 40-hex Git SHA")
	}
	if e := safeText("environment", rec.Environment, 512); e != nil {
		return e
	}
	times := []time.Time{rec.StartedAt, rec.FaultInjectedAt, rec.FaultClearedAt, rec.FinishedAt}
	for i, t := range times {
		if t.IsZero() {
			return invalid("missing timestamp")
		}
		if i > 0 && t.Before(times[i-1]) {
			return invalid("timestamps out of order")
		}
	}
	if err := validatePartition(rec); err != nil {
		return err
	}
	if err := validateObjectStoreOutage(rec); err != nil {
		return err
	}
	required := map[string]bool{}
	for _, item := range d.RequiredEvidence() {
		required[item.Key] = true
		if _, ok := rec.Observations[item.Key]; !ok && rec.Verdict != VerdictAborted {
			return invalid("missing evidence %q", item.Key)
		}
	}
	if len(rec.Observations) > 64 {
		return invalid("too many observations")
	}
	for k, v := range rec.Observations {
		if !required[k] {
			return invalid("unexpected evidence key")
		}
		if e := safeText("observation "+k, v, maxObservationBytes); e != nil {
			return e
		}
	}
	if len(rec.Deviations) > 64 {
		return invalid("too many deviations")
	}
	for _, v := range rec.Deviations {
		if e := safeText("deviation", v, 2048); e != nil {
			return e
		}
	}
	switch rec.Verdict {
	case VerdictPassed:
		if len(rec.Deviations) != 0 || !rec.CleanupVerified {
			return invalid("a passed record requires no deviations and verified cleanup")
		}
		// Short attempts remain useful as failed or aborted evidence.
		duration := rec.FaultClearedAt.Sub(rec.FaultInjectedAt)
		if rec.DrillID == "m7-database-outage" && duration < 2*time.Minute {
			return invalid("a passed database outage drill requires at least two minutes of downtime")
		}
		if rec.DrillID == "m7-host-power-loss" && duration < 5*time.Minute {
			return invalid("a passed host power loss drill requires at least five minutes powered off")
		}
	case VerdictFailed:
		if len(rec.Deviations) == 0 {
			return invalid("a failed record must list its deviations")
		}
	case VerdictAborted:
	default:
		return invalid("unknown verdict")
	}
	return nil
}

func validatePartition(rec Record) error {
	p := rec.Partition
	if rec.DrillID != "m7-network-partition" {
		if p != nil {
			return invalid("partition supplied for a different drill")
		}
		return nil
	}
	// A failed or aborted attempt may end before selection or transition.
	passed := rec.Verdict == VerdictPassed
	if p == nil || p.Variant == "" && p.PartialStartedAt == nil {
		if passed {
			return invalid("a passed network partition requires an explicit variant")
		}
		return nil
	}
	switch p.Variant {
	case "blackhole":
		if p.PartialStartedAt != nil {
			return invalid("blackhole has no partial phase")
		}
		if passed && rec.FaultClearedAt.Sub(rec.FaultInjectedAt) < 5*time.Minute {
			return invalid("a passed blackhole requires at least five minutes")
		}
	case "rst_then_partial":
		at := p.PartialStartedAt
		if at != nil && (at.Before(rec.FaultInjectedAt) || at.After(rec.FaultClearedAt)) {
			return invalid("partial phase starts outside the fault window")
		}
		if passed && (at == nil || at.Sub(rec.FaultInjectedAt) < 30*time.Second || !at.Before(rec.FaultClearedAt)) {
			return invalid("a passed RST variant requires at least 30 seconds of refusal followed by a partial partition")
		}
	default:
		return invalid("unknown network partition variant")
	}
	return nil
}

func validateObjectStoreOutage(rec Record) error {
	o := rec.ObjectStoreOutage
	if rec.DrillID != "m7-object-store-outage" {
		if o != nil {
			return invalid("object store outage supplied for a different drill")
		}
		return nil
	}
	passed := rec.Verdict == VerdictPassed
	if o == nil || o.Variant == "" && o.StoredChunks == nil && len(o.WorkerPasses) == 0 {
		if passed {
			return invalid("a passed object store outage requires the injection point and worker passes")
		}
		return nil
	}
	switch o.Variant {
	case "before_first_put", "mid_upload", "at_manifest":
	default:
		return invalid("unknown object store outage variant")
	}
	if o.StoredChunks != nil && *o.StoredChunks < 0 {
		return invalid("negative stored chunk count")
	}
	for i, at := range o.WorkerPasses {
		if at.IsZero() || at.Before(rec.FaultInjectedAt) || !at.Before(rec.FaultClearedAt) {
			return invalid("publication worker pass outside the outage")
		}
		if i > 0 && !at.After(o.WorkerPasses[i-1]) {
			return invalid("publication worker passes must be strictly increasing")
		}
	}
	// Keep interrupted attempts and deviations from the intended fault.
	if passed {
		if o.StoredChunks == nil || (*o.StoredChunks == 0) != (o.Variant == "before_first_put") {
			return invalid("a passed outage requires a stored chunk count consistent with its injection point")
		}
		if len(o.WorkerPasses) < 3 {
			return invalid("a passed outage requires at least three publication worker passes")
		}
	}
	return nil
}

func safeText(field, v string, max int) error {
	if len(v) > max || strings.TrimSpace(v) == "" || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return invalid("%s must be non-empty bounded UTF-8", field)
	}
	for _, p := range secretPatterns {
		if p.MatchString(v) {
			return invalid("%s looks like it contains a secret; store a sanitized value or artifact digest", field)
		}
	}
	return nil
}
