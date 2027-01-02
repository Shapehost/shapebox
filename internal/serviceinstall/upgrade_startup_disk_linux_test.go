package serviceinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestUpgradeStartupDisk(t *testing.T) {
	for _, name := range []string{
		"clean", "missing-wants", "unrelated", "node-regular", "helper-regular", "valid-link", "relative-link", "dangling-link", "off-path-link", "entry-directory",
		"wants-link", "wants-dangling", "wants-file", "wants-owner", "wants-group", "wants-writable", "root-owner", "root-group", "root-writable", "root-link", "ancestor-link",
		"requires", "upholds", "other-wants", "node-drop-in", "helper-drop-in", "prefix-drop-in", "type-drop-in", "drop-in-link", "directory-limit", "off-path-root", "closed-root",
	} {
		t.Run(name, func(t *testing.T) {
			base := rootFixture(t)
			root := filepath.Join(base, "system")
			wants := filepath.Join(root, filepath.Base(TeardownWantsDir))
			journalOK(t, os.Mkdir(root, 0755))
			if name != "missing-wants" {
				journalOK(t, os.Mkdir(wants, 0755))
			}
			dir, err := os.Open(root)
			journalOK(t, err)
			defer dir.Close()
			put := func(path string) { t.Helper(); journalOK(t, os.WriteFile(path, []byte("unit"), 0644)) }
			link := func(target, path string) { t.Helper(); journalOK(t, os.Symlink(target, path)) }
			expected := root
			switch name {
			case "unrelated":
				put(filepath.Join(wants, "unrelated.service"))
				journalOK(t, os.Mkdir(filepath.Join(root, "unrelated.service.d"), 0755))
			case "node-regular":
				put(filepath.Join(wants, nodeUnitName))
			case "helper-regular":
				put(filepath.Join(wants, helperUnitName))
			case "valid-link", "relative-link":
				put(filepath.Join(root, nodeUnitName))
				target := filepath.Join(root, nodeUnitName)
				if name == "relative-link" {
					target = "../" + nodeUnitName
				}
				link(target, filepath.Join(wants, nodeUnitName))
			case "dangling-link":
				link("missing", filepath.Join(wants, helperUnitName))
			case "off-path-link":
				outside := filepath.Join(base, "other.service")
				put(outside)
				link(outside, filepath.Join(wants, helperUnitName))
			case "entry-directory":
				journalOK(t, os.Mkdir(filepath.Join(wants, nodeUnitName), 0755))
			case "wants-link", "wants-dangling", "wants-file":
				journalOK(t, os.Remove(wants))
				if name == "wants-file" {
					put(wants)
				} else {
					target := filepath.Join(base, "outside")
					if name == "wants-link" {
						journalOK(t, os.Mkdir(target, 0755))
					}
					link(target, wants)
				}
			case "wants-owner":
				journalOK(t, os.Chown(wants, 101, 0))
			case "wants-group":
				journalOK(t, os.Chown(wants, 0, 101))
			case "wants-writable":
				journalOK(t, os.Chmod(wants, 0775))
			case "root-owner":
				journalOK(t, os.Chown(root, 101, 0))
			case "root-group":
				journalOK(t, os.Chown(root, 0, 101))
			case "root-writable":
				journalOK(t, os.Chmod(root, 0777))
			case "root-link":
				journalOK(t, os.Rename(root, root+".old"))
				link(root+".old", root)
			case "ancestor-link":
				alias := filepath.Join(base, "alias")
				link(base, alias)
				expected = filepath.Join(alias, "system")
				journalOK(t, dir.Close())
				dir, err = os.Open(expected)
				journalOK(t, err)
				defer dir.Close()
			case "requires", "upholds", "other-wants":
				suffix := "." + name
				if name == "other-wants" {
					suffix = ".wants"
				}
				other := filepath.Join(root, "custom.target"+suffix)
				journalOK(t, os.Mkdir(other, 0755))
				link("../"+helperUnitName, filepath.Join(other, helperUnitName))
			case "node-drop-in", "helper-drop-in", "prefix-drop-in", "type-drop-in", "drop-in-link":
				dropIn := map[string]string{"node-drop-in": nodeUnitName + ".d", "helper-drop-in": helperUnitName + ".d", "prefix-drop-in": "shapebox-.service.d", "type-drop-in": "service.d", "drop-in-link": nodeUnitName + ".d"}[name]
				path := filepath.Join(root, dropIn)
				if name == "drop-in-link" {
					link("missing", path)
				} else {
					journalOK(t, os.Mkdir(path, 0755))
				}
			case "directory-limit":
				for i := 0; i < 65; i++ {
					journalOK(t, os.Mkdir(filepath.Join(root, fmt.Sprintf("extra%d.target.wants", i)), 0755))
				}
			case "off-path-root":
				expected = base
			case "closed-root":
				journalOK(t, dir.Close())
			}
			ok := name == "clean" || name == "missing-wants" || name == "unrelated"
			observed := false
			err = checkUpgradeStartupDiskAt(dir, expected, func() error {
				observed = true
				return nil
			})
			if (err == nil) != ok || observed != ok {
				t.Fatalf("disk check = %v, accepted = %v", err, ok)
			}
		})
	}
	t.Run("manager", func(t *testing.T) {
		root := rootFixture(t)
		wants := filepath.Join(root, filepath.Base(TeardownWantsDir))
		journalOK(t, os.Mkdir(wants, 0755))
		dir, err := os.Open(root)
		journalOK(t, err)
		defer dir.Close()
		if checkUpgradeStartupDiskAt(dir, root, func() error { return ErrRecoveryRequired }) == nil {
			t.Fatal("ignored failed manager check")
		}
		if checkUpgradeStartupDiskAt(dir, root, func() error {
			link := filepath.Join(wants, nodeUnitName)
			journalOK(t, os.Symlink("../"+nodeUnitName, link))
			journalOK(t, os.Remove(link))
			return nil
		}) == nil {
			t.Fatal("ignored startup change during manager check")
		}
	})
	for _, name := range []string{"stable", "new-entry", "removed-entry", "replaced-wants", "changed-wants", "new-dependency", "new-drop-in", "replaced-root", "closed-dependency", "closed-watch"} {
		t.Run("changed/"+name, func(t *testing.T) {
			base := rootFixture(t)
			root := filepath.Join(base, "system")
			wants := filepath.Join(root, filepath.Base(TeardownWantsDir))
			journalOK(t, os.MkdirAll(wants, 0755))
			dir, err := os.Open(root)
			journalOK(t, err)
			defer dir.Close()
			pin, err := pinUpgradeStartupDisk(dir, root)
			journalOK(t, err)
			defer pin.close()
			switch name {
			case "new-entry", "removed-entry":
				path := filepath.Join(wants, nodeUnitName)
				journalOK(t, os.Symlink("../"+nodeUnitName, path))
				if name == "removed-entry" {
					journalOK(t, os.Remove(path))
				}
			case "replaced-wants":
				journalOK(t, os.Rename(wants, wants+".old"))
				journalOK(t, os.Mkdir(wants, 0755))
			case "changed-wants":
				journalOK(t, os.Chmod(wants, 0700))
			case "new-dependency":
				journalOK(t, os.Mkdir(filepath.Join(root, "late.target.requires"), 0755))
			case "new-drop-in":
				journalOK(t, os.Mkdir(filepath.Join(root, helperUnitName+".d"), 0755))
			case "replaced-root":
				journalOK(t, os.Rename(root, root+".old"))
				journalOK(t, os.MkdirAll(wants, 0755))
			case "closed-dependency":
				journalOK(t, pin.dependencies[0].dir.Close())
			case "closed-watch":
				journalOK(t, pin.changes.Close())
			}
			if pin.intact() != (name == "stable") {
				t.Fatal("changed disk observation accepted")
			}
		})
	}
}
