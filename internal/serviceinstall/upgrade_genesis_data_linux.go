package serviceinstall

import (
	"context"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Transfer exclusive ownership of the original lockData descriptor once.
// The caller protects the path and cancels parent if the installation
// changes. Never wrap a borrowed or duplicated descriptor.
type upgradeGenesisDataLock struct {
	claimed atomic.Bool
	data    *os.File
	confirm func(context.Context) error
}

// Check both the pinned directory and its name. Replacing DATA must not
// let an old, still locked descriptor stand in for the current directory.
// Inspect the existing lock without taking or upgrading a missing or shared one.
func lockedUpgradeDataStamp(data *os.File) (upgradeJournalStamp, error) {
	return lockedUpgradeDirectoryStamp(data, false)
}

// The system unit directory may be readable by other users. DATA and
// configuration must retain their exact private mode.
func lockedUpgradeDirectoryStamp(data *os.File, systemUnits bool) (upgradeJournalStamp, error) {
	defer runtime.KeepAlive(data)
	var opened, named unix.Stat_t
	if unix.Fstat(int(data.Fd()), &opened) != nil || unix.Lstat(data.Name(), &named) != nil ||
		opened.Mode&unix.S_IFMT != unix.S_IFDIR || opened.Mode&0022 != 0 ||
		(!systemUnits && opened.Mode != unix.S_IFDIR|0700) || opened.Uid != 0 || opened.Gid != 0 ||
		opened.Dev != named.Dev || opened.Ino != named.Ino || opened.Ctim != named.Ctim {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	root := upgradeJournalStamp{uint64(opened.Dev), opened.Ino, opened.Ctim, opened.Size}
	raw, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(int(data.Fd())))
	if err != nil {
		return upgradeJournalStamp{}, ErrRecoveryRequired
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 9 && f[0] == "lock:" && f[2] == "FLOCK" && f[3] == "ADVISORY" && f[4] == "WRITE" &&
			strings.HasSuffix(f[6], ":"+strconv.FormatUint(root.Ino, 10)) && f[7] == "0" && f[8] == "EOF" {
			return root, nil
		}
	}
	return upgradeJournalStamp{}, ErrRecoveryRequired
}

// Offline only. Compare the stamped empty journal across the host probe,
// both witness refreshes and the final clock read in leaseGenesis. Ownership
// passes to the returned lease only after the last scan. Evidence itself
// performs no filesystem work while the consumer holds database locks.
func (w upgradeIssuerWitness) leaseLockedGenesis(parent context.Context, owner *upgradeGenesisDataLock, s upgradeCurrentSource, pin upgradeGenesisPin, rows []string, probe upgradeGenesisProbe) (upgradegrant.GenesisLease, error) {
	if owner == nil || owner.data == nil || !owner.claimed.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	data := owner.data
	// Consume only an already exclusive descriptor. Reacquiring it here
	// could conceal a gap between the caller's review and this lease.
	root, err := lockedUpgradeDataStamp(data)
	if upgradeReviewExpired(parent) || err != nil {
		data.Close()
		return nil, ErrRecoveryRequired
	}
	lock := &upgradeGenesisLock{release: func() { data.Close() }}
	var before *upgradeJournalSnapshot
	lock.scan = func(snapshot upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		current, err := lockedUpgradeDataStamp(data)
		if err != nil || current != root {
			return nil, ErrRecoveryRequired
		}
		before, err = scanUpgradeJournal(data, nil)
		if err != nil || len(before.attempts) != 0 || snapshot.HeadSHA256 != snapshot.InstallReceiptSHA256 ||
			hash([]byte(before.install["intent.json"])) != snapshot.InstallIntentSHA256 ||
			hash([]byte(before.install["complete.json"])) != snapshot.InstallReceiptSHA256 {
			return nil, ErrRecoveryRequired
		}
		return upgradeConsumption{}, nil
	}
	observe := probe.Observe
	if observe != nil {
		probe.Observe = func(ctx context.Context) (upgradeGenesisObservation, error) {
			o, err := observe(ctx)
			if err != nil || o.Host.DataDir != data.Name() || o.Host.DataDevice != root.Dev || o.Host.DataInode != root.Ino {
				return upgradeGenesisObservation{}, ErrRecoveryRequired
			}
			return o, nil
		}
	}
	lease, err := w.leaseGenesis(parent, lock, s, pin, rows, probe)
	if err != nil {
		return nil, err
	}
	// Any final owner or enrollment read must precede the last stamped
	// comparison. Never call it from Evidence under the issuer's SQL locks.
	if owner.confirm != nil && owner.confirm(lease.Context()) != nil {
		lease.Close()
		return nil, ErrRecoveryRequired
	}
	after, err := scanUpgradeJournal(data, nil)
	final, statErr := lockedUpgradeDataStamp(data)
	if err != nil || statErr != nil || final != root || before == nil || !reflect.DeepEqual(before, after) || upgradeReviewExpired(lease.Context()) {
		lease.Close()
		return nil, ErrRecoveryRequired
	}
	return lease, nil
}
