//go:build linux

package hostruntime

// SEC-90 slice 5e: the publication import's helpers act below descriptors.
// The fixtures and crash tests that call them with a directory or a profile
// go through these wrappers, which pin the directory (or the profile's
// workspace) by path, as the product pins the network workspace, and call
// the descriptor form.

import (
	"context"
	"os"
)

func publicationAtomicWrite(dir, name string, value any, hook func(string) error) error {
	d, err := pinPublicationRoot(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return publicationAtomicWriteAt(d, name, value, hook)
}

func publicationAdmissionWrite(dir, name string, value any) error {
	return publicationAtomicWrite(dir, name, value, nil)
}

// pinPublicationTestWorkspace pins the profile's owner workspace.
func pinPublicationTestWorkspace(p Profile) (*os.File, error) {
	return pinPublicationRoot(p.Workspace)
}

func allocatePublicationPair(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	return allocatePublicationPairWithHook(ctx, p, s, nil)
}

func allocatePublicationPairWithHook(ctx context.Context, p Profile, s PublicationRestoreSpec, h func(string) error) error {
	ws, err := pinPublicationTestWorkspace(p)
	if err != nil {
		return err
	}
	defer ws.Close()
	return allocatePublicationPairAt(ctx, ws, p, s, h)
}

func importOwnership(p Profile, s PublicationRestoreSpec) (publicationPairOwnership, error) {
	ws, err := pinPublicationTestWorkspace(p)
	if err != nil {
		return publicationPairOwnership{}, err
	}
	defer ws.Close()
	return importOwnershipAt(ws, s)
}

func publicationImportPairAbsent(p Profile, s PublicationRestoreSpec) error {
	ws, err := pinPublicationTestWorkspace(p)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer ws.Close()
	return publicationImportPairAbsentAt(ws, p, s)
}

// sealPublicationPairOf is sealPublicationPair of the profile's workspace.
func sealPublicationPairOf(ctx context.Context, p Profile, s PublicationRestoreSpec) error {
	ws, err := pinPublicationTestWorkspace(p)
	if err != nil {
		return err
	}
	defer ws.Close()
	return sealPublicationPair(ctx, ws, p, s)
}

// publicationImportFence is the fence of a fleet operation, pinned by path
// (the tests' fence checks).
func (f *PersistentFleet) publicationImportFence(s PublicationRestoreSpec) error {
	network, err := f.pinPublicationNetworkForImport()
	if err != nil {
		return err
	}
	defer network.Close()
	return f.publicationImportFenceAt(network, s)
}

// publicationImportManager is publicationImportManagerAt below a pin of the
// fleet directory of its own (the slice 5e path forms and the fixtures).
func (f *PersistentFleet) publicationImportManager(s PublicationRestoreSpec) (*PersistentManager, error) {
	fleet, err := f.pinFleet()
	if err != nil {
		return nil, err
	}
	defer fleet.Close()
	return f.publicationImportManagerAt(fleet, s)
}
