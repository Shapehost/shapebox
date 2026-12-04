package m3teardown

// The helper's guest console tail (CKP-12, carried by REV_S5 209328d6;
// runbook N1, bound by REV_S5 step 9).
//
// A REV_S5 helper (HELPER_A5 and HELPER_B5) opens a bounded tail of the
// guest serial console at every persistent boot, under the fixed root
// /var/lib/agents-cloud-helper/console (internal/hostruntime/
// console_tail_linux.go:41 at 209328d6). It makes that root with
// os.MkdirAll of its parent, so /var/lib/agents-cloud-helper is the tail's
// too, and nothing else at REV_S5 writes there. The layout is
// console/<owner>/<runtime>.log and <runtime>.log.1, directories 0700
// and files 0600, at most 32 KiB per file, 4 runtimes per owner and
// 64 owners; <owner> and <runtime> are opaque 32-hex operation IDs, or
// "base" for a non-fleet owner. The helper runs User=root, Group=61002
// (internal/serviceinstall/units.go at 209328d6) and neither the tail nor
// the helper changes a group or chowns, so every path of the tree is
// root:61002 (as the helper's /run/netns is: the W2⁗ report's D.7 guard,
// "directory 700 0:61002"; m5purge's OwnerHelper).
//
// /var/lib is one of r4's preserved listings, so without this binding W6's
// plan would record /var/lib/agents-cloud-helper and leave it, with the
// guest console bytes of every M5 machine, outside the archive. The
// coordinator's N1 decision (3 December; G12 #891 condition 3): r4 archives
// and removes the tail. It does so as one more allowlisted tree: the tail's
// parent /var/lib/agents-cloud-helper, inventoried and hashed at plan and
// renamed whole into the /var/lib anchor as helper-console, so the anchor
// holds console/ byte for byte and nothing of the tail is left under
// /var/lib (the /var/lib listing loses exactly that name).
//
// The entry is exact, not settled: the tail is written only by a running
// jailer and opened only at a persistent boot, and plan requires a drained
// workload (no undeleted machine, no open checkpoint), so no byte of it may
// change between plan and the rename. Any change refuses at
// 06-paths-settled like every other exact tree.
//
// Only an installation whose helper carries the tail binds it
// (M5Spec.ConsoleTail: the W2⁗ install of release A5). On the success path
// W3⁗'s create opened a tail before W6, so the tree is required: plan
// refuses when it is missing (fail closed: a REV_S5 helper that ran a
// machine and left no tail is not the bound state), and when it holds
// anything the tail does not create. An abandon binding derived from this
// installation inherits the entry; whether its shape had a launch (and so
// a tail) is that binding's review.

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// OriginHelper is a tree the running helper writes outside every installer
// journal: the REV_S5 guest console tail, bound by its own shape
// (checkConsoleTail), never by a receipt. Its owner policy is the helper's
// root:61002 only (Env.entryPolicy).
const OriginHelper Origin = "product_helper_runtime"

const (
	// HelperConsoleRoot is the console tail's parent (created by its
	// MkdirAll) and the allowlisted source; HelperConsole is the tail's root.
	HelperConsoleRoot = "/var/lib/agents-cloud-helper"
	HelperConsole     = HelperConsoleRoot + "/" + consoleTailDir
	consoleTailDir    = "console"
	// consoleTailArchive is the archive name under the /var/lib anchor.
	consoleTailArchive = "helper-console"
	// The tail's own bounds (console_tail_linux.go:45-49 at 209328d6).
	consoleTailFileBytes        = 32 << 10
	consoleTailRuntimesPerOwner = 4
	consoleTailOwners           = 64
)

// consoleTailID is the tail's owner and runtime name form (hostruntime's
// operationPattern).
var consoleTailID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// consoleTail reports whether the bound installation's helper keeps the
// guest console tail.
func consoleTail() bool {
	s := m5()
	return s != nil && s.ConsoleTail
}

// consoleTailEntry is the tail's archive move into the /var/lib anchor.
func consoleTailEntry(varlib string) EntrySpec {
	return EntrySpec{Source: HelperConsoleRoot, Target: varlib + "/" + consoleTailArchive, Origin: OriginHelper, Mutation: exact}
}

// consoleTailDescription is the allowlist's binding line for the tail.
func consoleTailDescription() string {
	if !consoleTail() {
		return ""
	}
	return fmt.Sprintf("binding: helper guest console tail %s (N1: required; every path the helper's root:%d; 0700 with exactly %s/, then <owner>/ 0700 and <runtime>.log or <runtime>.log.1 0600 of at most %d bytes, owner and runtime 32-hex IDs or owner \"base\", at most %d runtimes per owner and %d owners); unchanged from plan, archived to %s and removed",
		HelperConsoleRoot, NodeGID, consoleTailDir, consoleTailFileBytes, consoleTailRuntimesPerOwner, consoleTailOwners, Anchors[2]+"/"+consoleTailArchive)
}

// checkConsoleTail requires inv, the inventory of HelperConsoleRoot, to be
// exactly a tree the console tail creates, and nothing else.
func (e *Env) checkConsoleTail(inv Inventory) error {
	if !consoleTail() {
		return errors.New("the bound installation's helper keeps no console tail")
	}
	bad := func(rel string, r Record) error {
		return fmt.Errorf("helper console tail path differs from the tail's shape: %s/%s (%s %d:%d %o)", HelperConsoleRoot, rel, r.Kind, r.UID, r.GID, r.Mode)
	}
	// The helper's own identity (User=root, Group=61002): root:61002.
	root := func(r Record, kind string, mode uint32) bool {
		return r.Kind == kind && r.UID == e.RootUID && r.GID == NodeGID && r.Mode == mode
	}
	for _, rel := range []string{".", consoleTailDir} {
		r, ok := inv[rel]
		if !ok {
			return fmt.Errorf("helper console tail path missing: %s/%s", HelperConsoleRoot, rel)
		}
		if !root(r, "dir", 0o700) {
			return bad(rel, r)
		}
	}
	keys := make([]string, 0, len(inv))
	for k := range inv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	owners := map[string]map[string]bool{}
	for _, rel := range keys {
		r := inv[rel]
		if rel == "." || rel == consoleTailDir {
			continue
		}
		parts := strings.Split(rel, "/")
		if parts[0] != consoleTailDir {
			return bad(rel, r)
		}
		switch len(parts) {
		case 2:
			owner := parts[1]
			if (owner != "base" && !consoleTailID.MatchString(owner)) || !root(r, "dir", 0o700) {
				return bad(rel, r)
			}
			if owners[owner] == nil {
				owners[owner] = map[string]bool{}
			}
		case 3:
			name := parts[2]
			id := strings.TrimSuffix(strings.TrimSuffix(name, ".1"), ".log")
			if !consoleTailID.MatchString(id) || (name != id+".log" && name != id+".log.1") || !root(r, "file", 0o600) || r.Size > consoleTailFileBytes {
				return bad(rel, r)
			}
			if owners[parts[1]] == nil {
				return bad(rel, r)
			}
			owners[parts[1]][id] = true
		default:
			return bad(rel, r)
		}
	}
	if len(owners) > consoleTailOwners {
		return fmt.Errorf("helper console tail holds %d owners, more than the tail keeps (%d)", len(owners), consoleTailOwners)
	}
	for owner, runtimes := range owners {
		if len(runtimes) > consoleTailRuntimesPerOwner {
			return fmt.Errorf("helper console tail owner %s holds %d runtimes, more than the tail keeps (%d)", owner, len(runtimes), consoleTailRuntimesPerOwner)
		}
	}
	return nil
}
