package soak

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Storage evidence is supplied offline. Only the two input files are
// opened. Paths inside them are opaque relative names, never host lookups.
const (
	storageOwners   = "storage-owners.json"
	storageHost     = "storage-host.json"
	storageMaxBytes = 4 << 20
	storageMaxPaths = 50000
)

var storageKinds = []string{"runtime", "checkpoint", "snapshot"}
var storageComponent = regexp.MustCompile(`^[a-zA-Z0-9._+@-]{1,255}$`)

type storageCapture[T any] struct {
	Capture  string       `json:"capture"`
	Taken    time.Time    `json:"taken"`
	Complete bool         `json:"complete"`
	Roots    map[string]T `json:"roots"`
}

type storagePair[T any] struct {
	Baseline storageCapture[T] `json:"baseline"`
	Final    storageCapture[T] `json:"final"`
}

type storageFile[T any] struct {
	Version int                       `json:"version"`
	Source  string                    `json:"source"`
	RunID   string                    `json:"run_id"`
	Nodes   map[string]storagePair[T] `json:"nodes"`
}

// StorageCounts reports differences without exposing platform paths or owner IDs.
type StorageCounts struct {
	Node            string `json:"node"`
	Root            string `json:"root"`
	BaselineUnowned int    `json:"baseline_unowned"`
	FinalUnowned    int    `json:"final_unowned"`
	NewUnowned      int    `json:"new_unowned"`
	FinalMissing    int    `json:"final_missing"`
}

// StorageEvidence binds the per-root counts to both supplied files.
type StorageEvidence struct {
	OwnersSHA256 string          `json:"owners_sha256"`
	HostSHA256   string          `json:"host_sha256"`
	Counts       []StorageCounts `json:"counts"`
}

func readStorageFile[T any](path, source, runID string, dst *storageFile[T]) (string, bool) {
	raw, ok := readEvidence(path, storageMaxBytes, dst)
	if !ok || dst.Version != 1 || dst.Source != source || dst.RunID != runID || runID == "" || len(dst.Nodes) == 0 || len(dst.Nodes) > 64 {
		return "", false
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), true
}

func validStoragePath(p string) bool {
	if len(p) > 1024 || p == "." || !fs.ValidPath(p) {
		return false
	}
	for component := range strings.SplitSeq(p, "/") {
		if !storageComponent.MatchString(component) {
			return false
		}
	}
	return true
}

type ownerPaths = map[string]string

func storageDifference(host []string, owners ownerPaths) (map[string]bool, int, bool) {
	if host == nil || owners == nil || len(host) > storageMaxPaths || len(owners) > storageMaxPaths {
		return nil, 0, false
	}
	for p, id := range owners {
		if !validStoragePath(p) || !identifier.MatchString(id) {
			return nil, 0, false
		}
	}
	seen, unowned := make(map[string]bool, len(host)), map[string]bool{}
	for _, p := range host {
		if !validStoragePath(p) || seen[p] {
			return nil, 0, false
		}
		seen[p] = true
		if _, ok := owners[p]; !ok {
			unowned[p] = true
		}
	}
	// Inventories list files only. A claimed file cannot also contain
	// another path, even if both input files make the same mistake.
	if hasStorageAncestor(owners) || hasStorageAncestor(seen) {
		return nil, 0, false
	}
	matched := len(host) - len(unowned)
	return unowned, len(owners) - matched, true
}

func hasStorageAncestor[T any](paths map[string]T) bool {
	for p := range paths {
		for i := range p {
			if p[i] == '/' {
				if _, ok := paths[p[:i]]; ok {
					return true
				}
			}
		}
	}
	return false
}

func storageMatches(a storageCapture[ownerPaths], b storageCapture[[]string]) bool {
	return a.Complete && b.Complete && identifier.MatchString(a.Capture) && a.Capture == b.Capture &&
		!a.Taken.IsZero() && !b.Taken.IsZero() && len(a.Roots) == len(storageKinds) && len(b.Roots) == len(storageKinds)
}

func compareStorage(rep *Report, dir, runID string) *StorageEvidence {
	var owners storageFile[ownerPaths]
	var host storageFile[[]string]
	o, ok := readStorageFile(filepath.Join(dir, storageOwners), "control_plane", runID, &owners)
	if !ok {
		return nil
	}
	h, ok := readStorageFile(filepath.Join(dir, storageHost), "host", runID, &host)
	if !ok || len(owners.Nodes) != len(host.Nodes) || !rep.Finished.After(rep.Started) {
		return nil
	}
	for _, k := range rep.Kernel {
		if _, ok := host.Nodes[k.Node]; !ok {
			return nil
		}
	}
	result := &StorageEvidence{OwnersSHA256: o, HostSHA256: h}
	var nodes []string
	for node := range owners.Nodes {
		nodes = append(nodes, node)
	}
	slices.Sort(nodes)
	for _, node := range nodes {
		a, b := owners.Nodes[node], host.Nodes[node]
		if !nodeName.MatchString(node) || !storageMatches(a.Baseline, b.Baseline) || !storageMatches(a.Final, b.Final) ||
			a.Baseline.Capture == a.Final.Capture || a.Baseline.Taken.After(rep.Started) || b.Baseline.Taken.After(rep.Started) ||
			a.Final.Taken.Before(rep.Finished) || b.Final.Taken.Before(rep.Finished) {
			return nil
		}
		for _, root := range storageKinds {
			base, missing, ok := storageDifference(b.Baseline.Roots[root], a.Baseline.Roots[root])
			if !ok || missing != 0 {
				return nil
			}
			final, missing, ok := storageDifference(b.Final.Roots[root], a.Final.Roots[root])
			if !ok {
				return nil
			}
			c := StorageCounts{Node: node, Root: root, BaselineUnowned: len(base), FinalUnowned: len(final), FinalMissing: missing}
			for p := range final {
				if !base[p] {
					c.NewUnowned++
				}
			}
			result.Counts = append(result.Counts, c)
		}
	}
	return result
}

// Combined runs share one whole-node evidence pair covering the entire
// interval. Never select a convenient pair among conflicting submissions.
func addStorage(rep *Report, runs []recordedRun) {
	var source *recordedRun
	for i := range runs {
		dir := runs[i].dir
		_, o := os.Lstat(filepath.Join(dir, storageOwners))
		_, h := os.Lstat(filepath.Join(dir, storageHost))
		if os.IsNotExist(o) && os.IsNotExist(h) {
			continue
		}
		if source != nil {
			rep.Checks = append(rep.Checks, Check{Name: "storage_paths", Status: "fail", Detail: "multiple storage evidence pairs"})
			return
		}
		source = &runs[i]
	}
	if source == nil {
		rep.Checks = append(rep.Checks, Check{Name: "storage_paths", Status: "skipped", Detail: "no storage evidence supplied"})
		return
	}
	rep.Storage = compareStorage(rep, source.dir, source.info.RunID)
	if rep.Storage == nil {
		rep.Checks = append(rep.Checks, Check{Name: "storage_paths", Status: "fail", Detail: "incomplete or inconsistent storage evidence"})
		return
	}
	for _, c := range rep.Storage.Counts {
		rep.Checks = append(rep.Checks, Check{Name: "storage_paths", Target: c.Node + "/" + c.Root, Status: statusOf(c.FinalUnowned == 0 && c.FinalMissing == 0),
			Baseline: float64(c.BaselineUnowned), Final: float64(c.FinalUnowned), Limit: "no final unowned or missing files",
			Detail: fmt.Sprintf("new unowned=%d missing=%d", c.NewUnowned, c.FinalMissing)})
	}
}
