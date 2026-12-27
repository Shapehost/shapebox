//go:build integration

package nodeclient

import "os"

// OpenPairedFixture reuses the controlled open to forbid lock creation,
// trust rebinding and enrollment. The worker never inherits DATA.
func OpenPairedFixture(c Config, root *os.File) (*Client, error) {
	if root == nil || c.StateDirectory != "/proc/self/fd/3/." {
		return nil, errPairedChallenge
	}
	pinned, err := pinStateRoot(c.StateDirectory)
	if err != nil {
		return nil, errPairedChallenge
	}
	defer pinned.Close()
	a, err := pinned.Stat()
	b, e := root.Stat()
	if err != nil || e != nil || !os.SameFile(a, b) {
		return nil, errPairedChallenge
	}
	return openClient(c, true, pinned, true)
}
