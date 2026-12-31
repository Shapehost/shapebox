//go:build linux && integration && ins01vm && ins01cycle && ins01writer

package serviceinstall

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
)

// Bind the one-use latch to the claim before it is spent. The caller must
// never replace a failed inspection with a fresh prefix on the same slot.
type ins01WriterPrefixKey struct{}

type ins01WriterPrefix struct {
	used, failed atomic.Bool
	view         atomic.Pointer[ins01WriterView]
	result       atomic.Pointer[ins01WriterResult]
}

// Only the synchronous publisher can install another immutable view.
// Readers cannot advance it by reporting a new filesystem observation.
type ins01WriterView struct {
	root    upgradeJournalStamp
	journal *upgradeJournalSnapshot
	phase   int
}

type ins01WriterResult struct {
	original writerIntentFiles
	parent   upgradeJournalStamp
	forms    upgradeFormScan
	reviewed string
}

const (
	ins01BeforeJournal = iota
	ins01EmptyJournal
	ins01EmptyAttempt
	ins01PlanOnly
	ins01IntentOnly
)

// Even the final observer must see exactly the original installation,
// quiet worker and empty staging directory. Reopen backup files from that
// observer's DATA descriptor, including after releasing the writer locks.
func (r *ins01WriterResult) backups(data *os.File) (valid bool) {
	closeFile := func(f *os.File) {
		if f.Close() != nil {
			valid = false
		}
	}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	root, err := files.open(data, upgradeBackupRootName, true)
	if err != nil {
		return false
	}
	defer closeFile(root)
	names, err := journalNames(root, 1)
	if err != nil || len(names) != 1 || names[0] != r.reviewed || files.stamps[root.Name()] != r.parent {
		return false
	}
	dir, err := files.open(root, r.reviewed, true)
	if err != nil {
		return false
	}
	defer closeFile(dir)
	names, err = journalNames(dir, 3)
	if err != nil || len(names) != 3 || len(r.forms.files[0]) != 3 || files.stamps[dir.Name()] != r.forms.dirs[0] {
		return false
	}
	for path, want := range r.forms.files[0] {
		got, stamp, err := readUpgradeForm(int(dir.Fd()), filepath.Base(path), want.mode)
		if err != nil || got != want || stamp != r.forms.stamps[0][path] {
			return false
		}
	}
	parent, ok := ownerDirectoryStamp(root)
	leaf, held := ownerDirectoryStamp(dir)
	return ok && held && parent == r.parent && leaf == r.forms.dirs[0]
}

// The input records predate the writer's first mkdir. All other receipt
// checks, including independent recovery and service checks, still apply.
func (p *ins01WriterPrefix) changed(root upgradeJournalStamp, before *upgradeJournalSnapshot) bool {
	if p == nil || p.failed.Load() || before == nil {
		return false
	}
	r := p.result.Load()
	return r != nil && r.original.root == root && reflect.DeepEqual(r.original.journal, before) && !p.failed.Load()
}

func (p *ins01WriterPrefix) guard(data *os.File) error {
	if p == nil || data == nil || p.failed.Load() {
		return ErrRecoveryRequired
	}
	current := p.view.Load()
	if current == nil {
		if requireNoUpgradeJournal(data) == nil && p.view.Load() == nil && !p.failed.Load() {
			return nil
		}
	} else {
		root, ok := ownerDirectoryStamp(data)
		got, err := scanUpgradeJournal(data, nil)
		r := p.result.Load()
		if ok && root == current.root && err == nil && reflect.DeepEqual(got, current.journal) &&
			(r == nil || current.phase == ins01IntentOnly && r.backups(data)) &&
			p.view.Load() == current && p.result.Load() == r && !p.failed.Load() {
			if last, ok := ownerDirectoryStamp(data); ok && last == root {
				return nil
			}
		}
	}
	p.failed.Store(true)
	return ErrRecoveryRequired
}

// The production publisher verifies the same files against its own held
// descriptors after every callback. Mirror only the four permitted creates
// for the observer. Neither an ordinary guard nor a peer can advance this
// mirror. A failed publisher permanently invalidates the entire attempt.
func (p *ins01WriterPrefix) advance(data *os.File, plan, intent string) (result error) {
	defer func() {
		if result != nil {
			p.failed.Store(true)
		}
	}()
	old := p.view.Load()
	if data == nil || old == nil || p.failed.Load() || !p.used.Load() || p.result.Load() != nil {
		return ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return ErrRecoveryRequired
	}
	got, err := scanUpgradeJournal(data, nil)
	if err != nil {
		return ErrRecoveryRequired
	}
	if root == old.root && reflect.DeepEqual(got, old.journal) {
		return nil
	}
	next := &ins01WriterView{root, got, old.phase + 1}
	if !old.accepts(next, data.Name(), plan, intent) || !p.view.CompareAndSwap(old, next) {
		return ErrRecoveryRequired
	}
	return nil
}

func (old *ins01WriterView) accepts(next *ins01WriterView, path, plan, intent string) bool {
	a, b := old.journal, next.journal
	if plan == "" || (next.phase == ins01IntentOnly) != (intent != "") || next.phase != old.phase+1 ||
		next.root.Dev != old.root.Dev || next.root.Ino != old.root.Ino ||
		next.phase != ins01EmptyJournal && next.root != old.root || !maps.Equal(a.install, b.install) ||
		len(b.stamps) != len(a.stamps)+1 {
		return false
	}
	name := "0001-" + hash([]byte(plan))
	journal := filepath.Join(path, "service-upgrade")
	attempt := filepath.Join(journal, name)
	var added, parent, body string
	records := b.records[name]
	if next.phase != ins01EmptyJournal && (len(b.attempts) != 1 || b.attempts[0] != name || len(b.records) != 1 || records == nil) {
		return false
	}
	switch next.phase {
	case ins01EmptyJournal:
		if len(b.attempts) != 0 || len(b.records) != 0 {
			return false
		}
		added = journal
	case ins01EmptyAttempt:
		if len(records) != 0 {
			return false
		}
		added, parent = attempt, journal
	case ins01PlanOnly:
		if len(records) != 1 || records["plan.json"] != plan {
			return false
		}
		added, parent, body = filepath.Join(attempt, "plan.json"), attempt, plan
	case ins01IntentOnly:
		if len(records) != 2 || records["plan.json"] != plan || records["intent.json"] != intent {
			return false
		}
		added, parent, body = filepath.Join(attempt, "intent.json"), attempt, intent
	default:
		return false
	}
	file := b.stamps[added]
	if file.Dev != old.root.Dev || file.Ino == 0 || a.stamps[added].Ino != 0 || b.remaining != a.remaining-int64(len(body)) {
		return false
	}
	for key, was := range a.stamps {
		now := b.stamps[key]
		if now.Dev != was.Dev || now.Ino != was.Ino || key != parent && now != was {
			return false
		}
	}
	return true
}
