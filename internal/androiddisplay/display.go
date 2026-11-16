// Package androiddisplay implements the fixed native Android display policy.
package androiddisplay

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"time"
)

const Width = 720
const Height = 1280
const MaxPNG = 4 << 20
const FrameInterval = 2 * time.Second

var ErrInvalid = errors.New("invalid Android display operation")

type Input struct {
	Action                                string
	X, Y, EndX, EndY, DurationMS, KeyCode int
}

func Geometry(w, h int) bool { return w == Width && h == Height || w == Height && h == Width }
func (q Input) Valid() bool  { return q.ValidFor(Width, Height) }
func (q Input) ValidFor(width, height int) bool {
	if !Geometry(width, height) {
		return false
	}
	point := func(x, y int) bool { return x >= 0 && x < width && y >= 0 && y < height }
	switch q.Action {
	case "tap":
		return point(q.X, q.Y) && q.EndX == 0 && q.EndY == 0 && q.DurationMS == 0 && q.KeyCode == 0
	case "swipe":
		return point(q.X, q.Y) && point(q.EndX, q.EndY) && q.DurationMS >= 1 && q.DurationMS <= 1000 && q.KeyCode == 0
	case "key":
		if q.X != 0 || q.Y != 0 || q.EndX != 0 || q.EndY != 0 || q.DurationMS != 0 {
			return false
		}
		switch q.KeyCode {
		case 3, 4, 19, 20, 21, 22, 66, 67:
			return true
		}
	}
	return false
}

type Backend interface {
	Capture(context.Context) ([]byte, error)
	Input(context.Context, Input) error
}

// Decode checks dimensions before allocating pixels and accepts only the fixed
// native image, retaining the existing desktop's smaller-than-4MiB pixel budget.
func Decode(raw []byte) (image.Image, error) { return DecodeFor(raw, Width, Height) }
func DecodeFor(raw []byte, width, height int) (image.Image, error) {
	if !Geometry(width, height) {
		return nil, ErrInvalid
	}
	if len(raw) == 0 || len(raw) > MaxPNG {
		return nil, ErrInvalid
	}
	c, e := png.DecodeConfig(bytes.NewReader(raw))
	if e != nil || c.Width != width || c.Height != height {
		return nil, ErrInvalid
	}
	image, e := png.Decode(bytes.NewReader(raw))
	if e != nil {
		return nil, ErrInvalid
	}
	return image, nil
}
