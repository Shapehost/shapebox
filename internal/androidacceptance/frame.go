package androidacceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/png"
	"time"
)

// Frame is one complete native frame in RGBA order.
type Frame struct {
	Width, Height int
	Pix           []byte
	ReceivedAt    time.Time
}

func (f *Frame) valid() bool {
	return f != nil && f.Width > 0 && f.Height > 0 && len(f.Pix) == f.Width*f.Height*4
}

func (f *Frame) rgb(x, y int) (int, int, int) {
	i := (y*f.Width + x) * 4
	return int(f.Pix[i]), int(f.Pix[i+1]), int(f.Pix[i+2])
}

// PNG encodes the complete frame and returns the bytes and their SHA-256.
func (f *Frame) PNG() ([]byte, string, error) {
	if !f.valid() {
		return nil, "", errors.New("invalid frame")
	}
	img := &image.NRGBA{Pix: append([]byte(nil), f.Pix...), Stride: f.Width * 4, Rect: image.Rect(0, 0, f.Width, f.Height)}
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 255
	}
	var b bytes.Buffer
	if e := png.Encode(&b, img); e != nil {
		return nil, "", e
	}
	h := sha256.Sum256(b.Bytes())
	return b.Bytes(), hex.EncodeToString(h[:]), nil
}

// Swipe-area colors rendered by fixtures/android-api-probe MainActivity.
const (
	SwipeNone  = "none"
	SwipeLeft  = "left"
	SwipeRight = "right"
)

var swipeColors = map[string][3]int{
	SwipeNone:  {170, 205, 245},
	SwipeLeft:  {170, 225, 190},
	SwipeRight: {255, 220, 160},
}

func swipeClass(r, g, b int) string {
	for name, c := range swipeColors {
		if abs(r-c[0]) <= 8 && abs(g-c[1]) <= 8 && abs(b-c[2]) <= 8 {
			return name
		}
	}
	return ""
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// ProbeScreen is the visible state of the probe activity located in a frame.
type ProbeScreen struct {
	Swipe        string `json:"swipe"`
	SwipeTop     int    `json:"swipe_top"`
	SwipeBottom  int    `json:"swipe_bottom"`
	ButtonSHA256 string `json:"button_sha256"`
	TapX         int    `json:"tap_x"`
	TapY         int    `json:"tap_y"`
}

// buttonBand is the probe button's fixed 120px layout height plus margin.
const buttonBand = 132

// LocateProbe finds the probe's colored swipe area by sampling two columns
// away from its centered label, and hashes the button band directly above it.
// It returns an error when the probe activity is not the visible screen.
func LocateProbe(f *Frame) (ProbeScreen, error) {
	var s ProbeScreen
	if !f.valid() || f.Width < 64 || f.Height < 400 {
		return s, errors.New("frame too small for probe layout")
	}
	left, right := f.Width/8, f.Width-f.Width/8
	classAt := func(y int) string {
		a := swipeClass(f.rgb(left, y))
		if a == "" || a != swipeClass(f.rgb(right, y)) {
			return ""
		}
		return a
	}
	// Bottom padding is 32px in layout units; scan upward from the lower third.
	y := f.Height - 1
	for y > f.Height/2 && classAt(y) == "" {
		y--
	}
	class := classAt(y)
	if class == "" {
		return s, errors.New("probe swipe area not visible")
	}
	bottom := y
	for y > 0 && classAt(y-1) == class {
		y--
	}
	top := y
	if bottom-top < 200 || top < buttonBand+64 {
		return s, errors.New("probe swipe area geometry unexpected")
	}
	band := f.Pix[(top-buttonBand)*f.Width*4 : top*f.Width*4]
	h := sha256.Sum256(band)
	return ProbeScreen{Swipe: class, SwipeTop: top, SwipeBottom: bottom, ButtonSHA256: hex.EncodeToString(h[:]), TapX: f.Width / 2, TapY: top - buttonBand/2}, nil
}
