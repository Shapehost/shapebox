//go:build !linux

package m3teardown

import "errors"

func specialsIdle(string, map[[2]uint64]bool, []specialProbe) error {
	return errors.New("the special file probe requires Linux")
}
