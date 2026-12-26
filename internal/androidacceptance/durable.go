package androidacceptance

import (
	"errors"
	"fmt"
	"hash/fnv"
)

// AC durable screen v1, drawn by the durable sample fixtures
// (fixtures/android-kotlin-durable and fixtures/android-jni-durable): four
// equal bands of height H/4. Band 0 is the app identity colour and the write
// target, band 1 the record state colour, band 2 sixteen equal cells showing
// generation (8 bits) then check (8 bits), most significant first, and band 3
// the identity colour again. A failed write forces BAD for the lifetime
// of the activity, even when the new record is readable.

// DurableFixtures maps each known durable fixture package to its identity colour.
var DurableFixtures = map[string][3]int{
	"com.agentscloud.kotlindurable": {150, 110, 210},
	"com.agentscloud.jnidurable":    {60, 170, 170},
}

// Durable record states.
const (
	DurableNone = "none"
	DurableOK   = "ok"
	DurableBad  = "bad"
)

var durableStates = map[string][3]int{
	DurableNone: {120, 140, 160},
	DurableOK:   {60, 180, 75},
	DurableBad:  {220, 50, 50},
}

var bitOn, bitOff = [3]int{250, 250, 250}, [3]int{20, 20, 20}

// DurableScreen is the visible state of a durable fixture located in a frame.
type DurableScreen struct {
	Package    string `json:"package"`
	State      string `json:"state"`
	Generation int    `json:"generation"`
	Check      int    `json:"check"`
	WriteX     int    `json:"write_x"`
	WriteY     int    `json:"write_y"`
}

func (s DurableScreen) String() string {
	return fmt.Sprintf("%s state=%s generation=%d check=%d", s.Package, s.State, s.Generation, s.Check)
}

// DurableCheck is the low byte of FNV-1a-32 over the canonical record
// "AC_DURABLE_V1 <package> <generation>\n" that the fixture shows when its
// stored record is exactly that content.
func DurableCheck(pkg string, generation int) int {
	h := fnv.New32a()
	fmt.Fprintf(h, "AC_DURABLE_V1 %s %d\n", pkg, generation)
	return int(h.Sum32() & 0xff)
}

// DurableExpect is the screen of pkg holding exactly generation (0 = no record).
func DurableExpect(pkg string, generation int) DurableScreen {
	if generation == 0 {
		return DurableScreen{Package: pkg, State: DurableNone}
	}
	return DurableScreen{Package: pkg, State: DurableOK, Generation: generation, Check: DurableCheck(pkg, generation)}
}

// Same compares the record content shown, not the tap geometry.
func (s DurableScreen) Same(o DurableScreen) bool {
	return s.Package == o.Package && s.State == o.State && s.Generation == o.Generation && s.Check == o.Check
}

func near(r, g, b int, c [3]int) bool {
	return abs(r-c[0]) <= 8 && abs(g-c[1]) <= 8 && abs(b-c[2]) <= 8
}

func classify(f *Frame, x1, x2, y int, table map[string][3]int) string {
	for name, c := range table {
		r1, g1, b1 := f.rgb(x1, y)
		r2, g2, b2 := f.rgb(x2, y)
		if near(r1, g1, b1, c) && near(r2, g2, b2, c) {
			return name
		}
	}
	return ""
}

// LocateDurable finds the durable screen by sampling two columns away from
// the centred label. It returns an error unless a complete, known durable
// screen is the visible content.
func LocateDurable(f *Frame) (DurableScreen, error) {
	var s DurableScreen
	if !f.valid() || f.Width < 64 || f.Height < 400 {
		return s, errors.New("frame too small for the durable screen")
	}
	left, right := f.Width/8, f.Width-f.Width/8
	identity := func(y int) string { return classify(f, left, right, y, DurableFixtures) }
	state := func(y int) string { return classify(f, left, right, y, durableStates) }
	y := 0
	for y < f.Height && identity(y) == "" {
		y++
	}
	if y == f.Height {
		return s, errors.New("durable screen not visible")
	}
	pkg, top := identity(y), y
	for y < f.Height && identity(y) == pkg {
		y++
	}
	band := y - top
	if y == f.Height {
		return s, errors.New("durable screen state band not visible")
	}
	st, stateTop := state(y), y
	if st == "" {
		return s, errors.New("durable screen state colour unknown")
	}
	for y < f.Height && state(y) == st {
		y++
	}
	if band < 64 || abs(y-stateTop-band) > 2 {
		return s, errors.New("durable screen geometry unexpected")
	}
	mid, below := y+band/2, y+band+band/4
	if below >= f.Height || identity(below) != pkg {
		return s, errors.New("durable screen bits band not closed by the identity band")
	}
	value := 0
	for i := 0; i < 16; i++ {
		r, g, b := f.rgb((2*i+1)*f.Width/32, mid)
		bit := 0
		switch {
		case near(r, g, b, bitOn):
			bit = 1
		case near(r, g, b, bitOff):
		default:
			return s, fmt.Errorf("durable screen bit %d unreadable", i)
		}
		value = value<<1 | bit
	}
	return DurableScreen{Package: pkg, State: st, Generation: value >> 8, Check: value & 0xff, WriteX: f.Width / 2, WriteY: top + band/2}, nil
}
