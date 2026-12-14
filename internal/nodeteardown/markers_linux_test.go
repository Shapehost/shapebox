//go:build linux

package nodeteardown

import (
	"os"
	"testing"
)

func TestRetainedMarkersAfterAppliedArchive(t *testing.T) {
	f := newApplyFixture(t, applyOptions{forwarding: true})
	fs, err := openFS(f.root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	if got, err := fs.observeRetainedMarkers(fxData); err != nil || got != (RetainedMarkers{}) {
		t.Fatal("unexpected baseline", got, err)
	}
	r, err := f.apply()
	if err != nil || r.Status != StatusApplied {
		t.Fatal(r.Status, err)
	}
	if _, err := os.Lstat(f.host(fxData + "/service-install")); !os.IsNotExist(err) {
		t.Fatal("install journal still present", err)
	}
	before := outsideSnapshot(t, f.root, nil)
	got, err := fs.observeRetainedMarkers(fxData)
	if err != nil || got != (RetainedMarkers{SystemAnchors: 3, DataAnchors: 1, Journal: true}) {
		t.Fatal(got, err)
	}
	if before != outsideSnapshot(t, f.root, nil) {
		t.Fatal("observation changed archive")
	}
	// Model a second installation which failed right after its new intent.
	// Its journal is distinct even when the pinned plan bytes are unchanged.
	f.intent()
	p := f.mustBuild()
	if p.Applicable || !hasUnattributed(p, fxData+"/"+JournalDirName, ReasonTeardownJournalPresent) {
		t.Fatal(p.Unattributed)
	}
	for _, a := range r.Receipt.Anchors {
		if !hasUnattributed(p, a.Path, ReasonForeignAnchor) {
			t.Fatal("missing retained anchor", a.Path)
		}
	}
}

func TestRetainedMarkersUnsafeRoot(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	fs, err := openFS(f.root, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.close()
	// Even an unresolved symlink counts. No directory entry is opened.
	if err = os.Symlink("/missing", f.host("/etc/"+AnchorPrefix+"bad")); err != nil {
		t.Fatal(err)
	}
	if got, err := fs.observeRetainedMarkers(fxData); err != nil || got != (RetainedMarkers{SystemAnchors: 1}) {
		t.Fatal(got, err)
	}
	if err = os.Symlink(fxData, f.host("/other")); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(f.host(fxData), 0755); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"/missing", "/other", fxData + "/../td-data", fxData} {
		if got, err := fs.observeRetainedMarkers(data); err == nil || got != (RetainedMarkers{}) {
			t.Fatal("unsafe or partial", data, got, err)
		}
	}
}
