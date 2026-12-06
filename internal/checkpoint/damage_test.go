package checkpoint

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func damageObjects(states map[string]string) [7]ObjectObservation {
	var out [7]ObjectObservation
	for i, n := range DamageObjectNames {
		s := ObjectIntact
		if v, ok := states[n]; ok {
			s = v
		}
		out[i] = ObjectObservation{Name: n, State: s}
	}
	return out
}

// Every pair of signals derives the higher class of the two, in the design
// order D7 > D4 > D6 > D3 > D5 > D2 > D1 (§2.1). Each class has single-signal
// rows; the pairs pin the order.
func TestDeriveDamageClassPriority(t *testing.T) {
	type signal struct {
		class  string
		states map[string]string
		dir    DirectoryObservation
	}
	signals := []signal{
		{DamageD7, map[string]string{ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}},
		{DamageD4, map[string]string{StateFileName: ObjectSubstituted}, DirectoryObservation{}},
		{DamageD6, map[string]string{ProvenanceObjectName: ObjectMissing}, DirectoryObservation{}},
		{DamageD3, map[string]string{RootFileName: ObjectMissing}, DirectoryObservation{}},
		{DamageD5, map[string]string{DataFileName: ObjectUnreadable}, DirectoryObservation{}},
		{DamageD2, map[string]string{manifestFileName: ObjectDigestMismatch}, DirectoryObservation{}},
		{DamageD1, map[string]string{MemoryFileName: ObjectDigestMismatch}, DirectoryObservation{}},
	}
	rank := map[string]int{}
	for i, s := range signals {
		rank[s.class] = i
		if got := DeriveDamageClass(damageObjects(s.states), s.dir); got != s.class {
			t.Errorf("single %s derived %s", s.class, got)
		}
	}
	for i, a := range signals {
		for j, b := range signals {
			if i >= j {
				continue
			}
			// Two signals on the same object cannot coexist; the provenance
			// pair (D7, D6) is the one such pair.
			merged := map[string]string{}
			clash := false
			for k, v := range a.states {
				merged[k] = v
			}
			for k, v := range b.states {
				if _, ok := merged[k]; ok {
					clash = true
				}
				merged[k] = v
			}
			if clash {
				continue
			}
			want := a.class
			if rank[b.class] < rank[a.class] {
				want = b.class
			}
			if got := DeriveDamageClass(damageObjects(merged), DirectoryObservation{}); got != want {
				t.Errorf("%s + %s derived %s, want %s", a.class, b.class, got, want)
			}
		}
	}
}

func TestDeriveDamageClassSignals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		states map[string]string
		dir    DirectoryObservation
		want   string
	}{
		{"intact", nil, DirectoryObservation{}, DamageIntact},
		{"state digest", map[string]string{StateFileName: ObjectDigestMismatch}, DirectoryObservation{}, DamageD1},
		{"root digest", map[string]string{RootFileName: ObjectDigestMismatch}, DirectoryObservation{}, DamageD2},
		{"data digest", map[string]string{DataFileName: ObjectDigestMismatch}, DirectoryObservation{}, DamageD2},
		{"data and state digest", map[string]string{DataFileName: ObjectDigestMismatch, StateFileName: ObjectDigestMismatch}, DirectoryObservation{}, DamageD2},
		{"foreign name", nil, DirectoryObservation{Foreign: []string{strings.Repeat("a", 64)}}, DamageD3},
		{"foreign name beats unreadable", map[string]string{MemoryFileName: ObjectUnreadable}, DirectoryObservation{Foreign: []string{strings.Repeat("a", 64)}}, DamageD3},
		{"directory substituted", nil, DirectoryObservation{Substituted: true}, DamageD4},
		{"directory substituted beats legacy", map[string]string{ProvenanceObjectName: ObjectMissing}, DirectoryObservation{Substituted: true}, DamageD4},
		{"metadata changed", map[string]string{MemoryFileName: ObjectMetadataChanged}, DirectoryObservation{}, DamageD4},
		{"manifest substituted", map[string]string{manifestFileName: ObjectSubstituted}, DirectoryObservation{}, DamageD4},
		{"provenance unreadable", map[string]string{ProvenanceObjectName: ObjectUnreadable}, DirectoryObservation{}, DamageD7},
		{"provenance substituted", map[string]string{ProvenanceObjectName: ObjectSubstituted}, DirectoryObservation{}, DamageD7},
		{"provenance metadata", map[string]string{ProvenanceObjectName: ObjectMetadataChanged}, DirectoryObservation{}, DamageD7},
		{"ownership missing", map[string]string{OwnershipObjectName: ObjectMissing}, DirectoryObservation{}, DamageUnclassified},
		{"ownership digest beats D7", map[string]string{OwnershipObjectName: ObjectDigestMismatch, ProvenanceObjectName: ObjectDigestMismatch}, DirectoryObservation{}, DamageUnclassified},
		{"foreign state on a named object", map[string]string{RootFileName: ObjectForeign}, DirectoryObservation{}, DamageUnclassified},
		{"foreign state on provenance", map[string]string{ProvenanceObjectName: ObjectForeign}, DirectoryObservation{}, DamageUnclassified},
	} {
		if got := DeriveDamageClass(damageObjects(tc.states), tc.dir); got != tc.want {
			t.Errorf("%s: derived %s, want %s", tc.name, got, tc.want)
		}
	}
}

func validDiagnosis() DamageDiagnosis {
	objects := damageObjects(map[string]string{StateFileName: ObjectDigestMismatch})
	for i := range objects {
		objects[i].Expected = ObjectIdentity{Bytes: 4096, SHA256: strings.Repeat("b", 64)}
		objects[i].Observed = &ObjectIdentity{Device: 1, Inode: uint64(10 + i), Bytes: 4096, Mode: 0100600, Links: 1, MTimeNS: 1, SHA256: strings.Repeat("c", 64)}
	}
	return DamageDiagnosis{Version: 1, CheckpointID: strings.Repeat("a", 32), ManifestSHA256: strings.Repeat("d", 64), Trigger: DamageTriggerCleanup, Objects: objects,
		SourceRoot: SourceDiskObservation{Status: SourceDiskMatches}, SourceData: SourceDiskObservation{Status: SourceDiskUnreadable, Errno: 5},
		OwnershipPhase: "source_exited", OwnershipRevision: 1, Class: DamageD1, ObservedAt: time.Date(2026, 11, 30, 12, 0, 0, 5, time.UTC)}
}

func TestDamageDiagnosisValid(t *testing.T) {
	d := validDiagnosis()
	if !d.Valid() {
		t.Fatal("fixture invalid")
	}
	for name, mutate := range map[string]func(*DamageDiagnosis){
		"version 2":                func(d *DamageDiagnosis) { d.Version = 2 },
		"bad checkpoint id":        func(d *DamageDiagnosis) { d.CheckpointID = strings.Repeat("A", 32) },
		"bad pin":                  func(d *DamageDiagnosis) { d.ManifestSHA256 = "x" },
		"unknown trigger":          func(d *DamageDiagnosis) { d.Trigger = "expiry" },
		"zero time":                func(d *DamageDiagnosis) { d.ObservedAt = time.Time{} },
		"class disagrees":          func(d *DamageDiagnosis) { d.Class = DamageD2 },
		"class intact":             func(d *DamageDiagnosis) { d.Class = DamageIntact },
		"object order":             func(d *DamageDiagnosis) { d.Objects[0], d.Objects[1] = d.Objects[1], d.Objects[0] },
		"unknown state":            func(d *DamageDiagnosis) { d.Objects[0].State = "rotten" },
		"foreign named object":     func(d *DamageDiagnosis) { d.Objects[0].State = ObjectForeign },
		"errno without unreadable": func(d *DamageDiagnosis) { d.Objects[0].Errno = 5 },
		"unreadable without errno": func(d *DamageDiagnosis) {
			d.Objects[0].State, d.Objects[0].Observed, d.Class = ObjectUnreadable, nil, DamageD5
		},
		"unreadable with digest": func(d *DamageDiagnosis) {
			d.Objects[0].State, d.Objects[0].Errno, d.Class = ObjectUnreadable, 5, DamageD5
		},
		"missing with observation":   func(d *DamageDiagnosis) { d.Objects[0].State, d.Class = ObjectMissing, DamageD3 },
		"intact without observation": func(d *DamageDiagnosis) { d.Objects[0].Observed = nil },
		"observation without digest": func(d *DamageDiagnosis) { d.Objects[0].Observed.SHA256 = "" },
		"observation inode zero":     func(d *DamageDiagnosis) { d.Objects[0].Observed.Inode = 0 },
		"expected mtime":             func(d *DamageDiagnosis) { d.Objects[0].Expected.MTimeNS = 1 },
		"expected bad digest":        func(d *DamageDiagnosis) { d.Objects[0].Expected.SHA256 = "x" },
		"expected negative bytes":    func(d *DamageDiagnosis) { d.Objects[0].Expected.Bytes = -1 },
		"foreign not hashed":         func(d *DamageDiagnosis) { d.Directory.Foreign, d.Class = []string{"unexpected.bin"}, DamageD3 },
		"foreign duplicate": func(d *DamageDiagnosis) {
			d.Directory.Foreign, d.Class = []string{strings.Repeat("e", 64), strings.Repeat("e", 64)}, DamageD3
		},
		"foreign over bound": func(d *DamageDiagnosis) {
			d.Class = DamageD3
			for i := 0; i <= MaxForeignNames; i++ {
				d.Directory.Foreign = append(d.Directory.Foreign, strings.Repeat(string("0123456789abcdef"[i%16]), 63)+string("0123456789abcdef"[i/16]))
			}
		},
		"truncated not full":       func(d *DamageDiagnosis) { d.Directory.ForeignTruncated = true },
		"source status unknown":    func(d *DamageDiagnosis) { d.SourceRoot.Status = "maybe" },
		"source errno on matches":  func(d *DamageDiagnosis) { d.SourceRoot.Errno = 5 },
		"source unreadable no err": func(d *DamageDiagnosis) { d.SourceData.Errno = 0 },
		"phase without revision":   func(d *DamageDiagnosis) { d.OwnershipRevision = 0 },
		"revision without phase":   func(d *DamageDiagnosis) { d.OwnershipPhase = "" },
		"phase not a word":         func(d *DamageDiagnosis) { d.OwnershipPhase = "Source Exited" },
		"negative revision":        func(d *DamageDiagnosis) { d.OwnershipRevision = -1 },
	} {
		x := validDiagnosis()
		mutate(&x)
		if x.Valid() {
			t.Errorf("%s: accepted", name)
		}
	}
	// The accepted variants of the same fields.
	for name, mutate := range map[string]func(*DamageDiagnosis){
		"unreadable with identity": func(d *DamageDiagnosis) {
			d.Objects[0].State, d.Objects[0].Errno, d.Objects[0].Observed.SHA256, d.Class = ObjectUnreadable, 5, "", DamageD5
		},
		"unreadable without identity": func(d *DamageDiagnosis) {
			d.Objects[0].State, d.Objects[0].Errno, d.Objects[0].Observed, d.Class = ObjectUnreadable, 5, nil, DamageD5
		},
		"missing": func(d *DamageDiagnosis) {
			d.Objects[0].State, d.Objects[0].Observed, d.Class = ObjectMissing, nil, DamageD3
		},
		"full truncated foreign": func(d *DamageDiagnosis) {
			d.Class, d.Directory.ForeignTruncated = DamageD3, true
			for i := 0; i < MaxForeignNames; i++ {
				d.Directory.Foreign = append(d.Directory.Foreign, strings.Repeat(string("0123456789abcdef"[i]), 64))
			}
		},
		"no ownership record": func(d *DamageDiagnosis) { d.OwnershipPhase, d.OwnershipRevision = "", 0 },
		"other trigger":       func(d *DamageDiagnosis) { d.Trigger = DamageTriggerRebootInventory },
	} {
		x := validDiagnosis()
		mutate(&x)
		if !x.Valid() {
			t.Errorf("%s: refused", name)
		}
	}
}

// Only canonical v1 bytes decode; every new or unknown field is refused, so
// a later slice's extension cannot be read by this one.
func TestDecodeDamageDiagnosisStrict(t *testing.T) {
	d := validDiagnosis()
	raw, e := json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodeDamageDiagnosis(raw)
	if e != nil || got.SHA256() != d.SHA256() || got.Class != DamageD1 {
		t.Fatal("canonical diagnosis refused", e)
	}
	invalid := validDiagnosis()
	invalid.Class = DamageD2
	invalidRaw, _ := json.Marshal(invalid)
	big := append([]byte(nil), raw[:len(raw)-1]...)
	big = append(big, []byte(`,"pad":"`+strings.Repeat("x", MaxDamageDiagnosisBytes)+`"}`)...)
	for name, b := range map[string][]byte{
		"empty":          nil,
		"oversized":      big,
		"trailing":       append(append([]byte(nil), raw...), ' '),
		"newline":        append(append([]byte(nil), raw...), '\n'),
		"second value":   append(append([]byte(nil), raw...), raw...),
		"unknown field":  []byte(strings.Replace(string(raw), `{"version":1,`, `{"version":1,"damage_fence":{},`, 1)),
		"field order":    []byte(strings.Replace(string(raw), `{"version":1,`, `{`, 1)[:len(raw)-len(`"version":1,`)-1] + `,"version":1}`),
		"indented":       []byte(strings.Replace(string(raw), `,"trigger"`, `, "trigger"`, 1)),
		"eight objects":  []byte(strings.Replace(string(raw), `],"directory"`, `,{"name":"x","state":"intact","expected":{"bytes":0}}],"directory"`, 1)),
		"class mismatch": invalidRaw,
	} {
		if _, e := DecodeDamageDiagnosis(b); e == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	// The hash binds every field and is domain separated.
	changed := d
	changed.ObservedAt = changed.ObservedAt.Add(time.Nanosecond)
	if changed.SHA256() == d.SHA256() || len(d.SHA256()) != 64 {
		t.Fatal("hash does not bind observed_at")
	}
}
