package nodeteardown

import "strings"

// RetainedMarkers counts names preventing a fresh teardown plan. Zero
// does not prove installation readiness or authority over any object.
type RetainedMarkers struct {
	SystemAnchors int  `json:"system_anchors"`
	DataAnchors   int  `json:"data_anchors"`
	Journal       bool `json:"teardown_journal_present"`
}

// Share only fixed roots. Each caller supplies DATA from its own validated
// source (installation plan or standalone observation).
func systemArchiveRoots() []string {
	return []string{"/etc", "/opt", "/var/lib"}
}

// Match names even if the digest, suffix, type or owner is wrong. The
// planner uses these prefixes only for refusal, never to adopt an archive.
func foreignAnchor(name string, dataRoot bool) bool {
	return strings.HasPrefix(name, ".agents-cloud-recovery-") ||
		strings.HasPrefix(name, ".agents-cloud-teardown-") ||
		strings.HasPrefix(name, AnchorPrefix) ||
		dataRoot && strings.HasPrefix(name, ".recovery-")
}

func retainedMarkers(data string, list func(string) ([]string, error)) (RetainedMarkers, error) {
	var m RetainedMarkers
	for _, dir := range append(systemArchiveRoots(), data) {
		names, err := list(dir)
		if err != nil {
			return RetainedMarkers{}, err
		}
		for _, name := range names {
			switch {
			case foreignAnchor(name, dir == data):
				if dir == data {
					m.DataAnchors++
				} else {
					m.SystemAnchors++
				}
			case dir == data && name == JournalDirName:
				// A pre-install observation has no interrupted Apply to resume.
				m.Journal = true
			}
		}
	}
	return m, nil
}
