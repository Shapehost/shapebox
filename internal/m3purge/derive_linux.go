//go:build linux

package m3purge

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

var hexPin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// teardownStep is the teardown's step journal record (internal/m3teardown
// apply.go stepRecord).
type teardownStep struct {
	ManifestSHA256 string          `json:"manifest_sha256"`
	Step           string          `json:"step"`
	Detail         json.RawMessage `json:"detail,omitempty"`
}

// teardownForwarding is the 03-forwarding-rollback completion detail.
type teardownForwarding struct {
	Snapshot json.RawMessage `json:"snapshot"`
	Journal  Inventory       `json:"network_journal"`
}

// derived is everything computed from the teardown's immutable records and
// the static tables: identical at plan and at apply.
type derived struct {
	Teardown       TeardownBinding
	Removals       []Removal
	KeptSecretLike []string
	// Expected archive trees keyed by anchor, with paths relative to the
	// anchor ("<target name>" and "<target name>/<rel>"); the anchor root and
	// its owner record are live observations added at plan.
	Expected map[string]Inventory
	Owner    []byte
}

// readTeardown reads one teardown record (root 0600, bounded).
func (e *Env) readTeardown(name string) ([]byte, Record, error) {
	return e.readRecordFile(TeardownState+"/"+name, 0o600, maxTeardownRecord)
}

func (e *Env) readTeardownStep(name, step, manifestSHA string) (json.RawMessage, string, error) {
	b, r, err := e.readTeardown(name)
	if err != nil {
		return nil, "", fmt.Errorf("teardown step record %s: %w", name, err)
	}
	var s teardownStep
	if err = decodeStrict(b, &s); err != nil {
		return nil, "", fmt.Errorf("teardown step record %s: %w", name, err)
	}
	if s.ManifestSHA256 != manifestSHA || s.Step != step {
		return nil, "", fmt.Errorf("teardown step record %s is bound to another manifest or step", name)
	}
	return s.Detail, r.SHA256, nil
}

var secretLikeName = regexp.MustCompile(`(?i)(key|token|ticket|secret|passw|credential|identity|database-url)`)

func secretLikeFile(rel string) bool {
	n := filepath.Base(rel)
	if n == "authorized_keys" || strings.HasSuffix(n, ".pub") {
		return false
	}
	return secretLikeName.MatchString(n)
}

func (e *Env) ownerOK(o Owner, r Record, cp TeardownBinding) bool {
	switch o {
	case OwnerRoot:
		return r.UID == e.RootUID && r.GID == e.RootGID
	case OwnerCP:
		return r.UID == cp.ControlPlaneUID && r.GID == cp.ControlPlaneGID
	case OwnerNode:
		return r.UID == m3teardown.NodeUID && r.GID == m3teardown.NodeGID
	}
	return false
}

// derive binds the teardown's receipt, manifest and step records to Bound and
// to each other, rebuilds every archived tree's recorded inventory, and
// selects the removals: recorded regular files that exactly one Secrets entry
// names, owner-only, with the expected owner.
func (e *Env) derive() (*derived, error) {
	if err := bind(); err != nil {
		return nil, err
	}
	if !hexPin.MatchString(Bound.ManifestSHA256) {
		return nil, errors.New("no reviewed manifest sha256 bound")
	}
	mb, mr, err := e.readTeardown(teardownManifest)
	if err != nil {
		return nil, fmt.Errorf("teardown manifest: %w", err)
	}
	if mr.SHA256 != Bound.ManifestSHA256 {
		return nil, fmt.Errorf("teardown manifest %s differs from the reviewed %s", mr.SHA256, Bound.ManifestSHA256)
	}
	var m m3teardown.Manifest
	if err = decodeStrict(mb, &m); err != nil {
		return nil, fmt.Errorf("teardown manifest: %w", err)
	}
	rb, rr, err := e.readTeardown(teardownReceipt)
	if err != nil {
		return nil, fmt.Errorf("teardown receipt (the teardown has not completed?): %w", err)
	}
	var rc m3teardown.Receipt
	if err = decodeStrict(rb, &rc); err != nil {
		return nil, fmt.Errorf("teardown receipt: %w", err)
	}
	if m.Version != teardownVersion || m.Installation != Installation || m.Hostname != m3teardown.Hostname || m.VMUUID != m3teardown.VMUUID {
		return nil, fmt.Errorf("teardown manifest is not the %s manifest (installation %q)", Installation, m.Installation)
	}
	if rc.Version != teardownVersion || rc.Scope != teardownScope || rc.Installation != Installation || rc.VMUUID != m3teardown.VMUUID || rc.ManifestSHA256 != mr.SHA256 {
		return nil, fmt.Errorf("teardown receipt is not bound to the reviewed %s manifest (installation %q)", Installation, rc.Installation)
	}
	if !rc.ServicesAbsent || !rc.InstallPathsAbsent || !rc.ListenerAbsent || len(rc.AccountsRemoved) != 3 {
		return nil, errors.New("teardown receipt does not record a completed teardown")
	}
	if rc.InstallJournalSHA256 != m.Journal.SHA256 || (Bound.JournalSHA256 != "" && rc.InstallJournalSHA256 != Bound.JournalSHA256) {
		return nil, errors.New("teardown install journal binding differs")
	}
	if Bound.DumpSHA256 != "" && rc.DatabaseDump.SHA256 != Bound.DumpSHA256 {
		return nil, errors.New("teardown database dump binding differs")
	}
	if rc.Database != m.Database || rc.CPAccount != m.CPAccount {
		return nil, errors.New("teardown receipt and manifest differ")
	}
	settledRaw, settledSHA, err := e.readTeardownStep(teardownSettledStep, teardownStepsSettled, mr.SHA256)
	if err != nil {
		return nil, err
	}
	settled := map[string]Inventory{}
	if err = decodeStrict(settledRaw, &settled); err != nil {
		return nil, fmt.Errorf("teardown settled record: %w", err)
	}
	fwdRaw, fwdSHA, err := e.readTeardownStep(teardownForwardStep, teardownStepsForward, mr.SHA256)
	if err != nil {
		return nil, err
	}
	var fwd teardownForwarding
	if err = decodeStrict(fwdRaw, &fwd); err != nil {
		return nil, fmt.Errorf("teardown forwarding record: %w", err)
	}

	tb := TeardownBinding{StateDir: TeardownState, ManifestSHA256: mr.SHA256, ReceiptSHA256: rr.SHA256, SettledSHA256: settledSHA, ForwardingSHA256: fwdSHA,
		InstallJournalSHA256: rc.InstallJournalSHA256, DumpSHA256: rc.DatabaseDump.SHA256, Database: m.Database,
		ControlPlaneUID: m.CPAccount.UID, ControlPlaneGID: m.CPAccount.GID}
	if m.CPAccount.Name != m3teardown.CPUser || m.CPAccount.UID < 100 || m.CPAccount.UID > 999 || m.CPAccount.GID < 100 || m.CPAccount.GID > 999 {
		return nil, errors.New("teardown control-plane account is not a system account")
	}
	spec := m3teardown.Allowlist()
	if len(m.Entries) != len(spec) || len(rc.Archived) != len(spec) {
		return nil, errors.New("teardown allowlist differs")
	}
	d := &derived{Expected: map[string]Inventory{}}
	needed := map[string]bool{}
	retained := AnchorsOf(Retained)
	targets := map[string]Inventory{}
	for i, en := range m.Entries {
		ar := rc.Archived[i]
		if en.EntrySpec != spec[i] || ar.Source != en.Source || ar.Target != en.Target || ar.Present != en.Present || en.Present != (en.Inventory != nil) {
			return nil, fmt.Errorf("teardown entry %d differs from the allowlist", i)
		}
		at := ArchivedTarget{Index: i, Source: en.Source, Target: en.Target, Mutation: string(en.Mutation), Present: en.Present}
		if !en.Present {
			if !en.Optional || ar.InventorySHA256 != "" {
				return nil, fmt.Errorf("teardown entry %d is absent but not optional", i)
			}
			tb.Archived = append(tb.Archived, at)
			continue
		}
		want := en.Inventory
		switch string(en.Mutation) {
		case settledMutation:
			want = settled[en.Source]
		case forwardingMutation:
			want = fwd.Journal
		}
		if want == nil {
			return nil, fmt.Errorf("teardown has no recorded inventory for %s", en.Source)
		}
		at.InventorySHA256, at.Paths = inventoryDigest(want), len(want)
		if at.InventorySHA256 != ar.InventorySHA256 {
			return nil, fmt.Errorf("teardown receipt inventory differs from its records for %s", en.Target)
		}
		if p, ok := Bound.InventoryPrefixes[en.Target]; !ok || !strings.HasPrefix(at.InventorySHA256, p) {
			return nil, fmt.Errorf("archived inventory of %s differs from the teardown report", en.Target)
		}
		anchor := filepath.Dir(en.Target)
		if !contains(Bound.Anchors, anchor) {
			return nil, fmt.Errorf("archive target outside the %s anchors: %s", Installation, en.Target)
		}
		for _, r := range retained {
			if under(en.Target, r) {
				return nil, fmt.Errorf("archive target inside a retained anchor: %s", en.Target)
			}
		}
		needed[anchor] = true
		targets[en.Target] = want
		tb.Archived = append(tb.Archived, at)
		if d.Expected[anchor] == nil {
			d.Expected[anchor] = Inventory{}
		}
		for rel, r := range want {
			key := filepath.Base(en.Target)
			if rel != "." {
				key += "/" + rel
			}
			d.Expected[anchor][key] = r
		}
	}
	if len(Bound.InventoryPrefixes) != len(targets) {
		return nil, errors.New("teardown report binds a different set of archive targets")
	}
	for _, a := range Bound.Anchors {
		if !needed[a] {
			return nil, fmt.Errorf("anchor %s holds no archived entry", a)
		}
		tb.Anchors = append(tb.Anchors, a)
	}
	if !reflect.DeepEqual(rc.Anchors, Bound.Anchors) || len(needed) != len(Bound.Anchors) {
		return nil, fmt.Errorf("teardown receipt anchors %v differ from %v", rc.Anchors, Bound.Anchors)
	}
	d.Teardown = tb

	// Removals: walk the recorded inventories in allowlist order.
	matched := map[int]bool{}
	secrets := Secrets()
	for _, at := range tb.Archived {
		inv := targets[at.Target]
		if inv == nil {
			continue
		}
		rels := make([]string, 0, len(inv))
		for rel := range inv {
			rels = append(rels, rel)
		}
		sort.Strings(rels)
		for _, rel := range rels {
			r := inv[rel]
			var hit []int
			for si, s := range secrets {
				if s.Source == at.Source && rel != "." && s.match(rel) {
					hit = append(hit, si)
				}
			}
			if len(hit) == 0 {
				if r.Kind == "file" && rel != "." && secretLikeFile(rel) {
					d.KeptSecretLike = append(d.KeptSecretLike, at.Target+"/"+rel)
				}
				continue
			}
			if len(hit) > 1 {
				return nil, fmt.Errorf("ambiguous secret classification for %s/%s", at.Target, rel)
			}
			s := secrets[hit[0]]
			p := at.Target + "/" + rel
			if r.Kind != "file" || !hexPin.MatchString(r.SHA256) || r.Mode&0o077 != 0 || !e.ownerOK(s.Owner, r, tb) {
				return nil, fmt.Errorf("recorded secret %s is not an owner-only file of %s (%s %d:%d %o)", p, s.Owner, r.Kind, r.UID, r.GID, r.Mode)
			}
			matched[hit[0]] = true
			d.Removals = append(d.Removals, Removal{Index: len(d.Removals), Class: s.Class, Source: at.Source, Anchor: filepath.Dir(at.Target), Target: at.Target, Rel: rel, Path: p, Owner: s.Owner, Record: r})
		}
	}
	for si, s := range secrets {
		if s.Required && !matched[si] {
			return nil, fmt.Errorf("required secret %s/%s is not in the recorded inventory", s.Source, s.Rel)
		}
	}
	if len(d.Removals) == 0 {
		return nil, errors.New("no recorded secret to remove")
	}
	d.Owner = append(canonical(map[string]string{"archive_id": Installation, "manifest_sha256": mr.SHA256}), '\n')
	return d, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
