package release

// FormatLicense is the first manifest format that makes the project's licence files
// mandatory (owner decision G4, 2026-12-05: Apache-2.0; REL-04). It keeps every
// FormatSBOM rule and adds one: the manifest must list LicensePath, NoticePath and
// ThirdPartyNoticesPath at the archive root, each a mode-0644 regular file of at
// least one byte, LICENSE and NOTICE at most MaxLicenseFileBytes. Their bytes are
// then bound by the ordinary per-file size and SHA-256 checks, so a tampered licence
// file fails like any other entry. Format 1 and FormatSBOM manifests (every release
// built before this format, including the M5 lab releases) verify exactly as
// before: a licence file there is an ordinary entry and nothing requires it. The
// format number is signed, so a format-3 manifest cannot be lowered to skip the rule
// without breaking the signature.
const FormatLicense = 3

// The project's own licence, notice and the combined third-party notices, at fixed
// archive paths.
const (
	LicensePath           = "LICENSE"
	NoticePath            = "NOTICE"
	ThirdPartyNoticesPath = "THIRD_PARTY_NOTICES"
)

// MaxLicenseFileBytes bounds LICENSE and NOTICE in a FormatLicense manifest. It is
// the release builder's bound for a packaged text file (Apache-2.0 is about 11 KiB).
const MaxLicenseFileBytes = 64 << 10

func requiresLicense(m Manifest) bool { return m.Format >= FormatLicense }

// licenseEntries reports whether a FormatLicense manifest lists every required
// licence file with the required mode and size. It is part of the canonical-manifest
// rules, so such a manifest without its licence files can be neither signed nor
// verified.
func licenseEntries(m Manifest) bool {
	limits := map[string]int64{LicensePath: MaxLicenseFileBytes, NoticePath: MaxLicenseFileBytes, ThirdPartyNoticesPath: MaxFileBytes}
	found := 0
	for _, f := range m.Files {
		limit, ok := limits[f.Path]
		if !ok {
			continue
		}
		if f.Mode != 0644 || f.Size < 1 || f.Size > limit {
			return false
		}
		found++
	}
	// Canonical paths are strictly increasing, so each path is counted at most once.
	return found == len(limits)
}
