package hostruntime

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
)

// Save the original helper's in-memory identities before waiting for
// approval. The command's Process field can change independently of the
// command pointer. An object first observed on delivery cannot fill a gap
// in the original challenge, even when the ownership journals agree.
type stopChallengeOwner struct {
	prepared PersistentOwnership
	launch   LaunchedOwnership
	command  *exec.Cmd
	process  *os.Process
	jailfd   int
	network  *PersistentNetwork
}

func (s *persistentSession) challengeOwnerLocked() stopChallengeOwner {
	o := stopChallengeOwner{prepared: s.ownership, launch: s.launched, command: s.command, jailfd: s.jailfd, network: s.network}
	if o.command != nil && o.command.Process != nil && !s.unspawned && o.command.Process.Pid == o.launch.Process.PID {
		o.process = o.command.Process
	}
	return o
}

func (o *stopChallengeOwner) matchesLocked(s *persistentSession) bool {
	return o.process != nil && *o == s.challengeOwnerLocked()
}

// Compare the two durable ownership records with the same helper's retained
// session. Never inspect a live PID after exit or infer original launch
// ticks or executable identity from the first journal read.
type stopLaunchPin struct {
	command *exec.Cmd
	process *os.Process
	launch  LaunchedOwnership
	files   stopJournalPair
}

func (p *stopVerificationPin) launchMatchesLocked() bool {
	s := p.session
	l := p.launch
	return s.launched == l.launch && s.command == l.command && l.command != nil && l.command.Process == l.process &&
		l.process != nil && l.process.Pid == l.launch.Process.PID &&
		s.proc == "/proc/"+strconv.Itoa(l.process.Pid) && !s.unspawned
}

// Other records such as containment and kernel intent have separate rules.
// A never-spawned marker is incompatible with a completed launch.
func (p *stopVerificationPin) readLaunchLocked() (stopLaunchPin, error) {
	var zero stopLaunchPin
	s := p.session
	if s.command == nil || s.command.Process == nil || s.unspawned {
		return zero, ErrRecoveryRequired
	}
	l := stopLaunchPin{command: s.command, process: s.command.Process}
	root, err := pinPersistentWorkspace(p.lock, p.manager.p.Workspace)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer root.Close()
	const family = "persistent-ownership"
	dir, err := openPersistentJournal(root, family)
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	defer dir.Close()
	l.files.dir, err = journalStat(dir)
	if err != nil || !journalPrivateDirectory(l.files.dir) {
		return zero, ErrRecoveryRequired
	}
	if _, err := lstatJournalAt(dir, s.id+unspawnedSuffix); !os.IsNotExist(err) {
		return zero, ErrRecoveryRequired
	}
	names := [2]string{s.id + ".prepared.json", s.id + ".launched.json"}
	for i, name := range names {
		st, err := lstatJournalAt(dir, name)
		if err != nil || !journalRecordStat(st) || st.Nlink != 1 || st.Mode&07777 != 0600 || st.Size > ownershipLimit {
			return zero, ErrRecoveryRequired
		}
		l.files.records[i] = st
		raw, err := readJournalAt(dir, name, true)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		var expected any = p.owner.prepared
		if i == 1 {
			if json.Unmarshal(raw, &l.launch) != nil || l.launch.Validate(p.owner.prepared) != nil {
				return zero, ErrRecoveryRequired
			}
			expected = l.launch
		}
		b, err := json.Marshal(expected)
		if err != nil || !bytes.Equal(raw, b) {
			return zero, ErrRecoveryRequired
		}
	}
	if syncJournalDir(dir) != nil || !l.files.unchanged(root, family, dir, names) {
		return zero, ErrRecoveryRequired
	}
	return l, nil
}

func (p *stopVerificationPin) recheckLaunchLocked() bool {
	if !p.launchMatchesLocked() {
		return false
	}
	next, err := p.readLaunchLocked()
	return err == nil && next.command == p.launch.command && next.process == p.launch.process &&
		next.launch == p.launch.launch && inventorySameStat(next.files.dir, p.launch.files.dir) &&
		inventorySameStat(next.files.records[0], p.launch.files.records[0]) &&
		inventorySameStat(next.files.records[1], p.launch.files.records[1]) && p.launchMatchesLocked()
}
