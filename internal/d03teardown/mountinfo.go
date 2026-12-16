package d03teardown

import (
	"errors"
	"slices"
	"strings"
)

func parseMountPoints(text string) ([]string, error) {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []string
	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		// Only ASCII spaces delimit mountinfo fields. A bind root can
		// contain literal whitespace without moving the mount point.
		left, right, ok := strings.Cut(line, " - ")
		fields, tail := strings.Split(left, " "), strings.SplitN(right, " ", 3)
		if !ok || len(fields) < 6 || len(tail) != 3 || slices.Contains(fields, "") || slices.Contains(tail, "") ||
			!strings.HasPrefix(fields[4], "/") || strings.HasPrefix(tail[2], " ") {
			return nil, errors.New("invalid mount inventory")
		}
		out = append(out, r.Replace(fields[4]))
	}
	return out, nil
}
