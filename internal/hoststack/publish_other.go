//go:build !linux

package hoststack

import "os"

// The installed command is Linux only. Keep the same no-overwrite
// semantics for offline validation on other systems.
func publishFirst(tmp, dst string) error {
	if err := os.Link(tmp, dst); err != nil {
		return err
	}
	return os.Remove(tmp)
}
