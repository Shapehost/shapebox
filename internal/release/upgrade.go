package release

// ValidUpgradeWindow checks release ordering. The caller must determine
// the actual predecessor from its reviewed catalog. Even without a
// predecessor the current release must be orderable by CompareVersions.
func ValidUpgradeWindow(current, previous string) bool {
	if previous == "" {
		_, err := CompareVersions(current, current)
		return err == nil
	}
	order, err := CompareVersions(previous, current)
	return err == nil && order < 0
}

// UpgradeNodeAgent selects the shared agent and helper executable for a
// binary upgrade. The manifest and record must come from the same successful
// full-archive verification with the required security floor. This checks
// only signed file properties, never issuer or installed state.
func UpgradeNodeAgent(m Manifest, compat *CompatRecord, cpSchema int) (Entry, bool) {
	if cpSchema < 1 || cpSchema > 9999 || compat == nil ||
		compat.Record.PreflightDigestVersion != 2 || compat.Record.CPMinSchemaVersion > cpSchema {
		return Entry{}, false
	}
	for _, entry := range m.Files {
		if entry.Path == "bin/node-agent" && entry.Mode == 0755 && entry.Size > 0 {
			return entry, true
		}
	}
	return Entry{}, false
}
