package androidorientation

import (
	"errors"
	"regexp"
)

// ErrStaleEpoch is returned before changing a ready display under the owner's lock.
var ErrStaleEpoch = errors.New("Android display epoch changed")
var ErrInvalid = errors.New("Android display orientation unconfirmed")
var epoch = regexp.MustCompile(`^[0-9a-f]{32}$`)
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Snapshot struct {
	Epoch       string `json:"epoch"`
	Orientation string `json:"orientation"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	Ready       bool   `json:"ready"`
}

func Dimensions(value string) (int, int) {
	switch value {
	case "portrait":
		return 720, 1280
	case "landscape":
		return 1280, 720
	}
	return 0, 0
}
func (s Snapshot) Valid() bool {
	w, h := Dimensions(s.Orientation)
	return epoch.MatchString(s.Epoch) && w != 0 && s.Width == w && s.Height == h
}
func ValidEpoch(s string) bool { return epoch.MatchString(s) }
