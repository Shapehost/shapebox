package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"
)

// CKP-10 slice S0 (docs/design/checkpoint-damaged-recovery.md §2.1, §7.3): the
// damage diagnosis DTOs and the one function that derives a damage class from
// per-object observations. Slice S1 produces them: Reader.DiagnoseDamage
// (damage_reader.go) fills one under the store lock, the helper's damage
// probe sends it, and the control plane records it. Nothing acts on a class
// yet: every path that could (fence, cold restart, collection, operator
// disposal) is a later slice. A diagnosis never authorizes a claim, a launch,
// a removal or a release.

// DamageDiagnosisVersion is the only diagnosis version a decoder accepts.
const DamageDiagnosisVersion = 1

// MaxDamageDiagnosisBytes bounds an encoded diagnosis like the prelaunch DTOs.
const MaxDamageDiagnosisBytes = 64 << 10

// Damage classes (§1.2). DamageIntact is the control: every observed object
// is intact. DamageUnclassified is any observation the design gives no class:
// it is held like every class and has no path at all.
const (
	DamageIntact       = "intact"
	DamageD1           = "d1_same_inode_digest"
	DamageD2           = "d2_digest_mismatch"
	DamageD3           = "d3_missing_or_extra"
	DamageD4           = "d4_substituted"
	DamageD5           = "d5_unreadable"
	DamageD6           = "d6_legacy"
	DamageD7           = "d7_invalid_provenance"
	DamageUnclassified = "unclassified"
)

// Object states (§2.1).
const (
	ObjectIntact          = "intact"
	ObjectDigestMismatch  = "digest_mismatch"
	ObjectMissing         = "missing"
	ObjectSubstituted     = "substituted"
	ObjectMetadataChanged = "metadata_changed"
	ObjectUnreadable      = "unreadable"
	ObjectForeign         = "foreign"
)

// Discovery triggers (§2.1).
const (
	DamageTriggerResumePreclaim    = "resume_preclaim"
	DamageTriggerCleanup           = "cleanup"
	DamageTriggerHistoricalCollect = "historical_collect"
	DamageTriggerTransitionDrain   = "transition_drain"
	DamageTriggerRebootInventory   = "reboot_inventory"
)

// Source disk pair status (§2.1).
const (
	SourceDiskMatches    = "matches"
	SourceDiskDiffers    = "differs"
	SourceDiskMissing    = "missing"
	SourceDiskUnreadable = "unreadable"
)

// ProvenanceObjectName and OwnershipObjectName name the two store records a
// diagnosis observes beside the five publication objects.
const (
	ProvenanceObjectName = ".provenance.json"
	OwnershipObjectName  = ".ownership.json"
)

// ManifestObjectName is the publication's manifest object.
const ManifestObjectName = manifestFileName

// DamageObjectNames lists the seven observed objects in diagnosis order.
var DamageObjectNames = [7]string{RootFileName, DataFileName, MemoryFileName, StateFileName, manifestFileName, ProvenanceObjectName, OwnershipObjectName}

// MaxForeignNames bounds the extra directory names a diagnosis reports.
const MaxForeignNames = 16

// The POSIX file type bits of ObjectIdentity.Mode (S_IFMT, S_IFREG).
const (
	damageModeType    = 0170000
	damageModeRegular = 0100000
)

// ObjectIdentity is the expected (provenance) or observed identity of one
// object. Size and digest come from the manifest when there is no provenance.
type ObjectIdentity struct {
	Device uint64 `json:"device,omitempty"`
	Inode  uint64 `json:"inode,omitempty"`
	Bytes  int64  `json:"bytes"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    uint32 `json:"uid,omitempty"`
	GID    uint32 `json:"gid,omitempty"`
	Links  uint64 `json:"links,omitempty"`
	// MTimeNS is set only on an observation.
	MTimeNS int64  `json:"mtime_ns,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// ObjectObservation is one object's observed state.
type ObjectObservation struct {
	Name     string          `json:"name"`
	State    string          `json:"state"`
	Expected ObjectIdentity  `json:"expected"`
	Observed *ObjectIdentity `json:"observed,omitempty"`
	// Errno is the errno class of an unreadable object, never its text.
	Errno int `json:"errno,omitempty"`
}

// DirectoryObservation is the publication directory's identity and the
// hashed names of up to MaxForeignNames extra entries.
type DirectoryObservation struct {
	Substituted bool     `json:"substituted"`
	Foreign     []string `json:"foreign,omitempty"`
	// ForeignTruncated is true when more extra names exist than are listed.
	ForeignTruncated bool `json:"foreign_truncated,omitempty"`
}

// SourceDiskObservation is the status of one source-owner disk (§2.3).
type SourceDiskObservation struct {
	Status string `json:"status"`
	Errno  int    `json:"errno,omitempty"`
}

// DamageDiagnosis is CheckpointDamageDiagnosis v1 (§2.1), without the signed
// challenge envelope S1 adds. Class must equal DeriveDamageClass over the
// observations: a diagnosis whose class disagrees is invalid.
type DamageDiagnosis struct {
	Version           int                   `json:"version"`
	CheckpointID      string                `json:"checkpoint_id"`
	ManifestSHA256    string                `json:"manifest_sha256"`
	Trigger           string                `json:"trigger"`
	Objects           [7]ObjectObservation  `json:"objects"`
	Directory         DirectoryObservation  `json:"directory"`
	SourceRoot        SourceDiskObservation `json:"source_root"`
	SourceData        SourceDiskObservation `json:"source_data"`
	OwnershipPhase    string                `json:"ownership_phase"`
	OwnershipRevision int64                 `json:"ownership_revision"`
	Class             string                `json:"class"`
	ObservedAt        time.Time             `json:"observed_at"`
}

var damageForeignName = regexp.MustCompile(`^[0-9a-f]{64}$`)
var damageOwnershipPhase = regexp.MustCompile(`^[a-z_]{1,32}$`)

func validObjectState(s string) bool {
	switch s {
	case ObjectIntact, ObjectDigestMismatch, ObjectMissing, ObjectSubstituted, ObjectMetadataChanged, ObjectUnreadable, ObjectForeign:
		return true
	}
	return false
}

func validTrigger(s string) bool {
	switch s {
	case DamageTriggerResumePreclaim, DamageTriggerCleanup, DamageTriggerHistoricalCollect, DamageTriggerTransitionDrain, DamageTriggerRebootInventory:
		return true
	}
	return false
}

func validSourceDisk(o SourceDiskObservation) bool {
	switch o.Status {
	case SourceDiskMatches, SourceDiskDiffers, SourceDiskMissing:
		return o.Errno == 0
	case SourceDiskUnreadable:
		return o.Errno > 0
	}
	return false
}

func (o ObjectObservation) valid(name string) bool {
	if o.Name != name || !validObjectState(o.State) || o.State == ObjectForeign || o.Expected.Bytes < 0 || o.Expected.MTimeNS != 0 {
		return false
	}
	if o.Expected.SHA256 != "" && !storeHash.MatchString(o.Expected.SHA256) {
		return false
	}
	if (o.State == ObjectUnreadable) != (o.Errno > 0) || o.Errno < 0 {
		return false
	}
	// A missing object has no observation. An unreadable one may have its
	// identity, never a digest. A name that is not a regular file (a symbolic
	// link, a directory, a FIFO) is substituted with its identity and no
	// digest: it has no content to read (slice S1). Every other state is a
	// complete bounded read with a content digest.
	switch o.State {
	case ObjectMissing:
		return o.Observed == nil
	case ObjectUnreadable:
		return o.Observed == nil || o.Observed.Inode != 0 && o.Observed.Bytes >= 0 && o.Observed.SHA256 == ""
	case ObjectSubstituted:
		if o.Observed != nil && o.Observed.SHA256 == "" {
			return o.Observed.Inode != 0 && o.Observed.Bytes >= 0 && o.Observed.Mode&damageModeType != 0 && o.Observed.Mode&damageModeType != damageModeRegular
		}
	}
	return o.Observed != nil && o.Observed.Inode != 0 && o.Observed.Bytes >= 0 && storeHash.MatchString(o.Observed.SHA256)
}

// Valid checks the diagnosis syntax and that its class is the one its
// observations derive. It proves nothing about any store.
func (d DamageDiagnosis) Valid() bool {
	if d.Version != DamageDiagnosisVersion || !storeID.MatchString(d.CheckpointID) || !storeHash.MatchString(d.ManifestSHA256) || !validTrigger(d.Trigger) || d.ObservedAt.IsZero() {
		return false
	}
	for i, o := range d.Objects {
		if !o.valid(DamageObjectNames[i]) {
			return false
		}
	}
	if len(d.Directory.Foreign) > MaxForeignNames || d.Directory.ForeignTruncated && len(d.Directory.Foreign) != MaxForeignNames {
		return false
	}
	for i, n := range d.Directory.Foreign {
		if !damageForeignName.MatchString(n) {
			return false
		}
		for j := 0; j < i; j++ {
			if d.Directory.Foreign[j] == n {
				return false
			}
		}
	}
	if !validSourceDisk(d.SourceRoot) || !validSourceDisk(d.SourceData) {
		return false
	}
	if d.OwnershipRevision < 0 || (d.OwnershipPhase == "") != (d.OwnershipRevision == 0) || d.OwnershipPhase != "" && !damageOwnershipPhase.MatchString(d.OwnershipPhase) {
		return false
	}
	return d.Class == DeriveDamageClass(d.Objects, d.Directory)
}

// SHA256 is the domain-separated hash of the canonical diagnosis bytes.
func (d DamageDiagnosis) SHA256() string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(append([]byte("agents-cloud/checkpoint-damage-diagnosis/v1\x00"), b...))
	return hex.EncodeToString(h[:])
}

// DecodeDamageDiagnosis accepts exactly one canonical v1 diagnosis: bounded,
// no unknown fields, no trailing data, the bytes json.Marshal produces, and
// Valid. Everything else is refused.
func DecodeDamageDiagnosis(raw []byte) (DamageDiagnosis, error) {
	var d DamageDiagnosis
	if len(raw) == 0 || len(raw) > MaxDamageDiagnosisBytes {
		return DamageDiagnosis{}, ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.More() {
		return DamageDiagnosis{}, ErrInvalid
	}
	canonical, e := json.Marshal(d)
	if e != nil || !bytes.Equal(canonical, raw) || !d.Valid() {
		return DamageDiagnosis{}, ErrInvalid
	}
	return d, nil
}

// DeriveDamageClass is the single class function (§2.1): tampering signals
// win, in the order D7 > D4 > D6 > D3 > D5 > D2 > D1. Objects are in
// DamageObjectNames order.
//
//   - D7: provenance present but not intact (it does not validate or bind
//     the pin).
//   - D4: the directory or any publication object substituted, or an object's
//     metadata changed.
//   - D6: provenance missing (legacy, never backfilled).
//   - D3: a publication object missing, or a foreign name in the directory.
//   - D5: a publication object unreadable.
//   - D2: root, data or manifest digest mismatch.
//   - D1: only memory or state digest mismatch.
//
// The ownership record is outside D1–D7: an ownership journal that is not
// intact, and a foreign state on a named object, are DamageUnclassified.
func DeriveDamageClass(objects [7]ObjectObservation, dir DirectoryObservation) string {
	publication := objects[:5]
	provenance, ownership := objects[5], objects[6]
	has := func(states ...string) bool {
		for _, o := range publication {
			for _, s := range states {
				if o.State == s {
					return true
				}
			}
		}
		return false
	}
	for _, o := range objects {
		if o.State == ObjectForeign {
			return DamageUnclassified
		}
	}
	if ownership.State != ObjectIntact {
		return DamageUnclassified
	}
	switch {
	case provenance.State != ObjectIntact && provenance.State != ObjectMissing:
		return DamageD7
	case dir.Substituted || has(ObjectSubstituted, ObjectMetadataChanged):
		return DamageD4
	case provenance.State == ObjectMissing:
		return DamageD6
	case has(ObjectMissing) || len(dir.Foreign) > 0:
		return DamageD3
	case has(ObjectUnreadable):
		return DamageD5
	}
	disk := false
	memory := false
	for i, o := range publication {
		if o.State != ObjectDigestMismatch {
			continue
		}
		if i == 2 || i == 3 {
			memory = true
		} else {
			disk = true
		}
	}
	switch {
	case disk:
		return DamageD2
	case memory:
		return DamageD1
	}
	return DamageIntact
}
