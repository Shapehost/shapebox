//go:build linux

package hostruntime

// SEC-90 slice 3: the no-launch and no-history proofs of the retirement,
// the never-launched terminal and the retirement refusal check that a
// record is absent from several journal families of one workspace,
// persistent-checkpoints among them. They checked each family directory by
// path (trusted) and then listed it and probed its records by path. A
// familyProbe pins the workspace once and opens each family below it, checks
// it on its descriptor, and lists and probes it relative to that descriptor,
// so an exchange between the check and the probe cannot hide a record.

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// familyProbe is a workspace pinned for absence proofs. root is nil when
// the workspace does not exist (every family is then absent).
type familyProbe struct {
	workspace string
	root      *os.File
	trusted   bool
}

// openFamilyProbe pins workspace without following a final symlink.
func openFamilyProbe(workspace string) (*familyProbe, error) {
	root, e := openJournalRoot(workspace)
	if errors.Is(e, unix.ENOENT) {
		return &familyProbe{workspace: workspace}, nil
	}
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	return &familyProbe{workspace: workspace, root: root}, nil
}

// Close closes the pinned workspace.
func (p *familyProbe) Close() {
	if p.root != nil {
		p.root.Close()
	}
}

// open opens the family directory name below the pinned workspace and checks
// it as trusted(parent, true) did: the workspace's ancestors by path, once
// (the path above the pin resolves as before), and the workspace and the
// family on their descriptors (root-owned directories that are not group-
// or other-writable). A missing family is (nil, nil). The caller closes the
// directory.
func (p *familyProbe) open(name string) (*os.File, error) {
	if p.root == nil {
		return nil, nil
	}
	d, e := openJournalBeneath(p.root, name)
	if errors.Is(e, unix.ENOENT) {
		return nil, nil
	}
	if journalLinkRefused(e) {
		return nil, errUntrustedNamespace
	}
	if e != nil {
		return nil, e
	}
	if !p.trusted {
		if e = trusted(p.workspace, true); e == nil {
			if st, se := journalStat(p.root); se != nil {
				e = se
			} else if !journalTrustedDirectory(st) {
				e = errUntrustedNamespace
			}
		}
		if e != nil {
			d.Close()
			return nil, e
		}
		p.trusted = true
	}
	st, e := journalStat(d)
	if e == nil && !journalTrustedDirectory(st) {
		e = errUntrustedNamespace
	}
	if e != nil {
		d.Close()
		return nil, e
	}
	return d, nil
}

// absent reports whether the workspace entry name is absent (a stat below
// the pinned workspace that finds nothing).
func (p *familyProbe) absent(name string) bool {
	if p.root == nil {
		return true
	}
	_, e := lstatJournalAt(p.root, name)
	return os.IsNotExist(e)
}
