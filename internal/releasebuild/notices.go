package releasebuild

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// buildNotices renders THIRD_PARTY_NOTICES for every component in the inventory. Identical
// license texts are printed once with the list of components they cover. Output depends
// only on sorted inputs, so it is deterministic.
func buildNotices(version, commit, licenseID string, inv *inventory) []byte {
	var b bytes.Buffer
	rule := strings.Repeat("=", 78) + "\n"
	fmt.Fprintf(&b, "THIRD-PARTY NOTICES for %s %s (source commit %s)\n\n", product, version, commit)
	b.WriteString("This archive's binaries link the Go standard library and the third-party Go\n")
	b.WriteString("modules below, and the control-plane embeds the vendored browser libraries\n")
	b.WriteString("below. The component list is derived from the Go build info embedded in each\n")
	b.WriteString("shipped binary and from the vendored-library provenance files; license files\n")
	b.WriteString("are copied verbatim from the verified module cache, the Go toolchain and the\n")
	b.WriteString("vendored sources. License identifiers are heuristic text matches, not legal\n")
	b.WriteString("conclusions. The sbom/*.spdx.json files carry the same inventory per binary.\n")
	fmt.Fprintf(&b, "The %s project itself is licensed under %s: see LICENSE and NOTICE\n", product, licenseID)
	b.WriteString("at the root of this archive.\n\n")
	b.WriteString("Source for the locally modified noVNC core/rfb.js (MPL-2.0) in this release\n")
	fmt.Fprintf(&b, "https://github.com/Shapehost/shapebox/blob/%s/internal/httpapi/vendor/novnc/core/rfb.js\n\n", commit)
	b.WriteString(rule + "COMPONENTS\n" + rule)
	for _, c := range inv.all {
		fmt.Fprintf(&b, "%s %s [%s] license: %s; used by: %s\n", c.Name, c.Version, c.Kind, strings.Join(c.licenseIDs(), ", "), strings.Join(c.Binaries, ", "))
	}
	type group struct {
		file       licenseFile
		components []string
	}
	groups := map[string]*group{}
	for _, c := range inv.all {
		for _, l := range c.Licenses {
			k := sha(l.Text)
			g := groups[k]
			if g == nil {
				g = &group{file: l}
				groups[k] = g
			}
			g.components = append(g.components, c.Name+" "+c.Version+" ("+l.Name+")")
		}
	}
	keys := make([]string, 0, len(groups))
	for k, g := range groups {
		sort.Strings(g.components)
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, c := groups[keys[i]], groups[keys[j]]
		if a.components[0] != c.components[0] {
			return a.components[0] < c.components[0]
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		g := groups[k]
		b.WriteString("\n" + rule)
		b.WriteString("Applies to:\n")
		for _, c := range g.components {
			b.WriteString("  " + c + "\n")
		}
		if g.file.ID != "" {
			b.WriteString("Recognized as: " + g.file.ID + "\n")
		}
		b.WriteString(rule)
		b.Write(g.file.Text)
		if !bytes.HasSuffix(g.file.Text, []byte("\n")) {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}
