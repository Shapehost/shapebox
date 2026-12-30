package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

// upgradeReleasePins comes from a reviewed release catalog and the control
// plane, never from a proposed grant or the archive. OtherKeys must include
// the active and retained execution keys and any independent witness keys.
type upgradeReleasePins struct {
	Version, ManifestSHA256    string
	Publisher                  ed25519.PublicKey
	OtherKeys                  []ed25519.PublicKey
	SecurityFloor              *int
	CPRelease, PreviousRelease string
	CPSchemaVersion            int
}

// Keep the exact signed manifest identity alongside the shared executable.
// No path is retained or reopened to derive any of these values.
type upgradeReleaseTarget struct {
	Version, ManifestSHA256, HelperSHA256 string
	HelperSize                            int64
}

// verifyUpgradeRelease checks the archive before acquiring database locks.
// A new request must recheck the pinned control-plane state in its transaction
// and pass HelperSHA256 to assessBinaryUpgrade for the generation and policy
// checks. This does not establish rollback eligibility on the installed node.
func verifyUpgradeRelease(ctx context.Context, manifest, signature, archive string, pins upgradeReleasePins) (upgradeReleaseTarget, error) {
	var zero upgradeReleaseTarget
	if !commandHash.MatchString(pins.ManifestSHA256) || len(pins.Publisher) != ed25519.PublicKeySize ||
		len(pins.OtherKeys) == 0 || pins.SecurityFloor == nil || pins.CPSchemaVersion < 1 || pins.CPSchemaVersion > 9999 ||
		(pins.Version != pins.CPRelease && pins.Version != pins.PreviousRelease) {
		return zero, ErrInvalid
	}
	for _, key := range pins.OtherKeys {
		if len(key) != ed25519.PublicKeySize || bytes.Equal(key, pins.Publisher) {
			return zero, ErrInvalid
		}
	}
	if !release.ValidUpgradeWindow(pins.CPRelease, pins.PreviousRelease) {
		return zero, ErrInvalid
	}
	m, compat, digests, err := release.VerifyWithDigests(ctx, manifest, signature, archive, pins.Publisher, release.Expectation{
		Version: pins.Version, OS: "linux", Arch: "amd64", MinSecurityEpoch: *pins.SecurityFloor,
	})
	if err != nil {
		return zero, err
	}
	entry, ok := release.UpgradeNodeAgent(m, compat, pins.CPSchemaVersion)
	if digests.ManifestSHA256 != pins.ManifestSHA256 || !ok {
		return zero, ErrConflict
	}
	// Validation continues after the final context-aware archive read.
	// A busy timer may also deliver cancellation after the deadline.
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return zero, context.DeadlineExceeded
	}
	return upgradeReleaseTarget{Version: m.Version, ManifestSHA256: pins.ManifestSHA256, HelperSHA256: entry.SHA256, HelperSize: entry.Size}, nil
}
