package hostruntime

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// rebootCollectionVersion2Sites are the reviewed version 2 comparisons of
// the collection paths that do not name a variant themselves (CKP-06 D1,
// design docs/reboot-deleted-owner-registration.md §3.5). Version 2 used to
// mean "cleaned owner"; since the DeletedOwner variant it means "a storage
// only owner of either variant", so every site must either name the variant
// it needs or be listed here with the reason it holds for both.
var rebootCollectionVersion2Sites = map[string]string{
	`if c.Version != 2 || !errors.Is(e, unix.ENOENT) {`:                                          "either variant may create the registry entry: neither was ever retired",
	`if e = readRebootJournal(dirfd, "root.json", &fence); os.IsNotExist(e) && c.Version == 2 {`: "either variant may publish the root fence first",
	`if c.Version == 2 {`: "branches on the variant inside (non-retirement proof, preconditions, completion)",
}

// TestRebootCollectionVersion2SitesNameAVariant scans the collection sources
// of both packages for version 2 comparisons. A new site that neither names
// CleanedOwner or DeletedOwner nor is reviewed above fails, so a DeletedOwner
// command can never reach a site that assumes a cleaned owner.
func TestRebootCollectionVersion2SitesNameAVariant(t *testing.T) {
	version2 := regexp.MustCompile(`\.Version\s*[!=]=\s*2\b`)
	seen := map[string]bool{}
	for _, name := range []string{"reboot_collection.go", "reboot_collection_linux.go", "../machines/reboot_collection.go", "../machines/reboot_cleaned_owner.go", "../machines/reboot_deleted_owner.go", "../machines/reboot_checkpoint_deleted_owner.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !version2.MatchString(line) {
				continue
			}
			site := strings.TrimSpace(line)
			if strings.Contains(site, "CleanedOwner") || strings.Contains(site, "DeletedOwner") {
				continue
			}
			if _, ok := rebootCollectionVersion2Sites[site]; !ok {
				t.Errorf("%s:%d: version 2 site names no variant and is not reviewed: %s", name, i+1, site)
			}
			seen[site] = true
		}
	}
	for site := range rebootCollectionVersion2Sites {
		if !seen[site] {
			t.Errorf("reviewed site no longer present: %s", site)
		}
	}
}
