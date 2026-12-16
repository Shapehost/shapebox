package m3teardown

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
)

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// Only ASCII spaces delimit mountinfo fields. A bind root can contain
// literal whitespace without moving the mount point or the options.
func mountFields(line string) ([]string, []string, error) {
	left, right, ok := strings.Cut(line, " - ")
	f, t := strings.Split(left, " "), strings.SplitN(right, " ", 3)
	if !ok || len(f) < 6 || len(t) != 3 || slices.Contains(f, "") || slices.Contains(t, "") ||
		!strings.HasPrefix(f[4], "/") || strings.HasPrefix(t[2], " ") {
		return nil, nil, errors.New("invalid mount inventory")
	}
	return f, t, nil
}

// ReadMountPoints lists the mount points guarded by M3/M5 teardown and purge.
func ReadMountPoints(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f, _, err := mountFields(sc.Text())
		if err != nil {
			return nil, err
		}
		out = append(out, mountEscapes.Replace(f[4]))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("empty mount inventory")
	}
	return out, nil
}

func parseMountinfo(text string) ([]struct {
	Point string
	LabMount
}, error) {
	var out []struct {
		Point string
		LabMount
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		f, t, err := mountFields(line)
		if err != nil {
			return nil, err
		}
		out = append(out, struct {
			Point string
			LabMount
		}{mountEscapes.Replace(f[4]), LabMount{
			MountID: f[0], Device: f[2], Source: mountEscapes.Replace(t[1]), FSType: t[0],
			Options: strings.Split(f[5], ","), SuperOptions: strings.Split(t[2], ","),
		}})
	}
	return out, nil
}
