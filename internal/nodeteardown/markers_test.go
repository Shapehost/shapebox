package nodeteardown

import (
	"errors"
	"strings"
	"testing"
)

func TestRetainedMarkers(t *testing.T) {
	const data = "/var/lib/test"
	sha := strings.Repeat("a", 64)
	names := map[string][]string{
		"/etc":     {AnchorPrefix + sha, ".agents-cloud-recovery-old", JournalDirName},
		"/opt":     {AnchorPrefix + sha + ".creating", ".recovery-other"},
		"/var/lib": {".agents-cloud-teardown-old"},
		data:       {".recovery-old", JournalDirName, AnchorPrefix + "malformed", "service-install"},
		"/other":   {},
	}
	list := func(root string) ([]string, error) {
		n, ok := names[root]
		if !ok {
			return nil, errors.New("unavailable")
		}
		return n, nil
	}
	// No current install is needed. The journal and all anchors still
	// prevent the next teardown, including malformed and unfinished names.
	got, err := retainedMarkers(data, list)
	if err != nil || got != (RetainedMarkers{SystemAnchors: 4, DataAnchors: 2, Journal: true}) {
		t.Fatal(got, err)
	}
	got, err = retainedMarkers("/other", list)
	if err != nil || got != (RetainedMarkers{SystemAnchors: 4}) {
		t.Fatal(got, err)
	}
	delete(names, "/var/lib")
	if got, err = retainedMarkers(data, list); err == nil || got != (RetainedMarkers{}) {
		t.Fatal("partial result", got, err)
	}
}
