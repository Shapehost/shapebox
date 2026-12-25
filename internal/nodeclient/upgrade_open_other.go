//go:build !linux

package nodeclient

// Installed service startup requires the Linux descriptor checks.
func OpenService(Config) (*Client, bool, error) { return nil, false, errJournalRequiresLinux }
