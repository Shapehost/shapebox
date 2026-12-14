package snapshotpublication

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CollectionProgress is durable evidence of a partially completed collection
// of ONE plan. The control plane stores it bound to the plan digest and hands
// it back with the next run's plan, so a collection that does not fit one
// bounded run continues instead of starting over. Progress only ever lets a
// later run skip keys that an earlier run already judged and, if
// unreferenced, deleted; the target manifest is still deleted last, in the run
// that judged the final key.
//
// Ordinary collections record the last deleted key of the sorted deletable
// set (ChunkAfter) and how many deletable keys precede and include it. A
// resumed run re-reads the target and every protector, recomputes the
// deletable set and refuses (ErrRetained) unless exactly DeletedChunks of its
// keys sort at or before ChunkAfter, and ChunkAfter is one of them.
//
// Sweeps record a cursor over the listed chunk prefix: every listed key at or
// before ChunkAfter was judged against every manifest present in the project.
// ManifestsSHA256 binds the complete manifest listing; a resumed sweep whose
// listing differs refuses. Window carries a partially judged window so that
// neither marking (reading every manifest) nor deletion of one window needs to
// fit in one run.
type CollectionProgress struct {
	Sweep                bool         `json:"sweep,omitempty"`
	ChunkAfter           string       `json:"chunk_after,omitempty"`
	ListedChunks         int          `json:"listed_chunks,omitempty"`
	DeletedChunks        int          `json:"deleted_chunks,omitempty"`
	RetainedSharedChunks int          `json:"retained_shared_chunks,omitempty"`
	ManifestsSHA256      string       `json:"manifests_sha256,omitempty"`
	Window               *SweepWindow `json:"window,omitempty"`
}

// SweepWindow is one partially judged window of listed chunk keys: the Keys
// keys strictly after the progress cursor, up to and including Last.
// KeysSHA256 binds that exact listing so a resumed run judges the same keys.
// Marked is a bitmap over the window's keys of those referenced by the first
// ManifestsApplied manifests of the bound manifest listing. Deletion starts
// only after every manifest is applied (MarksComplete); each deletion
// checkpoint then advances the cursor past the processed keys and rebases the
// window on the unprocessed remainder (same Last, fewer Keys, shifted marks).
type SweepWindow struct {
	Last             string `json:"last"`
	Keys             int    `json:"keys"`
	KeysSHA256       string `json:"keys_sha256"`
	Marked           string `json:"marked"`
	ManifestsApplied int    `json:"manifests_applied,omitempty"`
	MarksComplete    bool   `json:"marks_complete,omitempty"`
}

const (
	// MaxSweepWindow bounds one sweep window (and so the per-window memory and
	// the progress bitmap: 8 KiB, about 11 KiB encoded).
	MaxSweepWindow = 65536
	// MaxCollectionCount bounds every reported count. It is a sanity bound,
	// not a capacity limit: sweeps resume across runs without a total cap.
	MaxCollectionCount  = 1 << 40
	maxProgressKeyBytes = 1024
)

// Empty reports whether the progress records no work at all.
func (p CollectionProgress) Empty() bool {
	return p == (CollectionProgress{Sweep: p.Sweep})
}

func copyProgress(p CollectionProgress) CollectionProgress {
	if p.Window != nil {
		w := *p.Window
		p.Window = &w
	}
	return p
}

func progressKey(project, key string) bool {
	return len(key) <= maxProgressKeyBytes && utf8.ValidString(key) && strings.HasPrefix(key, chunkPrefix(project)) && len(key) > len(chunkPrefix(project)) && !strings.ContainsAny(key, "\x00\n\r")
}

func countOK(n int) bool { return n >= 0 && n <= MaxCollectionCount }

func decodeMarks(w SweepWindow) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(w.Marked)
	if err != nil || len(raw) != (w.Keys+7)/8 || base64.StdEncoding.EncodeToString(raw) != w.Marked {
		return nil, false
	}
	// Bits past the last key must be clear.
	if w.Keys%8 != 0 && raw[len(raw)-1]>>(uint(w.Keys%8)) != 0 {
		return nil, false
	}
	return raw, true
}

// ValidFor checks progress structure for one plan kind and project. It does not
// prove the progress is true; a resumed run checks it against storage.
func (p CollectionProgress) ValidFor(sweep bool, project string) bool {
	if p.Sweep != sweep || !countOK(p.ListedChunks) || !countOK(p.DeletedChunks) || !countOK(p.RetainedSharedChunks) {
		return false
	}
	if p.ChunkAfter != "" && !progressKey(project, p.ChunkAfter) {
		return false
	}
	if !sweep {
		return p.Window == nil && p.ListedChunks == 0 && p.RetainedSharedChunks == 0 && p.ManifestsSHA256 == "" && (p.ChunkAfter == "") == (p.DeletedChunks == 0) && (p.ChunkAfter == "" || sweepChunkName.MatchString(strings.TrimPrefix(p.ChunkAfter, chunkPrefix(project)))) && p.DeletedChunks <= MaxCollectionCount
	}
	if p.ListedChunks != p.DeletedChunks+p.RetainedSharedChunks || (p.ManifestsSHA256 != "" && !manifestDigestPattern.MatchString(p.ManifestsSHA256)) {
		return false
	}
	if (p.ChunkAfter != "" || p.Window != nil) && p.ManifestsSHA256 == "" {
		return false
	}
	if p.ChunkAfter == "" && p.ListedChunks != 0 {
		return false
	}
	if p.Window == nil {
		return true
	}
	w := *p.Window
	if w.Keys < 1 || w.Keys > MaxSweepWindow || !progressKey(project, w.Last) || w.Last <= p.ChunkAfter || !manifestDigestPattern.MatchString(w.KeysSHA256) || w.ManifestsApplied < 0 || w.ManifestsApplied > MaxSweepManifests {
		return false
	}
	_, ok := decodeMarks(w)
	return ok
}

// Follows reports whether p may replace old as the recorded progress of the
// same plan: it never moves backwards, never unmarks a key, never changes the
// bound manifest listing, and replaces a window only by its own unprocessed
// remainder or, when that window's listing changed, by a fresh unmarked window.
func (p CollectionProgress) Follows(old CollectionProgress) bool {
	if p.Sweep != old.Sweep || p.ChunkAfter < old.ChunkAfter || p.ListedChunks < old.ListedChunks || p.DeletedChunks < old.DeletedChunks || p.RetainedSharedChunks < old.RetainedSharedChunks {
		return false
	}
	if old.ManifestsSHA256 != "" && p.ManifestsSHA256 != old.ManifestsSHA256 {
		return false
	}
	if p.ChunkAfter == old.ChunkAfter {
		if p.ListedChunks != old.ListedChunks || p.DeletedChunks != old.DeletedChunks || p.RetainedSharedChunks != old.RetainedSharedChunks {
			return false
		}
		if old.Window == nil {
			return true // a window may start
		}
		if p.Window == nil {
			return false
		}
		w, o := *p.Window, *old.Window
		newMarks, ok1 := decodeMarks(w)
		oldMarks, ok2 := decodeMarks(o)
		if !ok1 || !ok2 {
			return false
		}
		if w.Last != o.Last || w.Keys != o.Keys || w.KeysSHA256 != o.KeysSHA256 {
			// A window whose listing changed restarts unmarked.
			for _, b := range newMarks {
				if b != 0 {
					return false
				}
			}
			return w.ManifestsApplied == 0 && !w.MarksComplete
		}
		if w.ManifestsApplied < o.ManifestsApplied || (o.MarksComplete && (!w.MarksComplete || w.Marked != o.Marked || w.ManifestsApplied != o.ManifestsApplied)) {
			return false
		}
		for i := range oldMarks {
			if oldMarks[i]&^newMarks[i] != 0 {
				return false
			}
		}
		return true
	}
	if old.Window != nil && p.ChunkAfter < old.Window.Last {
		// Deletion progress inside a fully marked window: the remainder of
		// the same window, with the same marking.
		o := *old.Window
		if !o.MarksComplete || p.Window == nil || p.Window.Last != o.Last || !p.Window.MarksComplete || p.Window.Keys >= o.Keys || p.Window.ManifestsApplied != o.ManifestsApplied {
			return false
		}
		return p.remainderOf(old)
	}
	// Any other advance leaves the cursor at or past every recorded window
	// key. A window that starts there is first recorded at that cursor, so its
	// marks are never introduced together with a cursor move.
	return p.Window == nil
}

// remainderOf checks a rebased window against the fully marked window it
// replaces: the shift-many processed keys left it, the remainder keeps
// exactly their marks, and the processed keys are counted with every marked
// one retained. Later runs delete every unmarked remainder key without
// reading a manifest, so a remainder that dropped a mark is refused.
func (p CollectionProgress) remainderOf(old CollectionProgress) bool {
	oldMarks, ok1 := decodeMarks(*old.Window)
	newMarks, ok2 := decodeMarks(*p.Window)
	if !ok1 || !ok2 {
		return false
	}
	shift, retained := old.Window.Keys-p.Window.Keys, 0
	for i := 0; i < old.Window.Keys; i++ {
		switch {
		case i < shift:
			if marked(oldMarks, i) {
				retained++
			}
		case marked(oldMarks, i) != marked(newMarks, i-shift):
			return false
		}
	}
	return p.ListedChunks-old.ListedChunks <= shift && p.RetainedSharedChunks-old.RetainedSharedChunks == retained
}

func setMark(marks []byte, i int)     { marks[i/8] |= 1 << uint(i%8) }
func marked(marks []byte, i int) bool { return marks[i/8]&(1<<uint(i%8)) != 0 }

// keysDigest binds an ordered key listing; each key is length-prefixed so no
// two listings share an encoding.
func keysDigest(keys []string) string {
	var b bytes.Buffer
	for _, k := range keys {
		b.WriteString(strconv.Itoa(len(k)))
		b.WriteByte(':')
		b.WriteString(k)
	}
	return digest(b.Bytes())
}
