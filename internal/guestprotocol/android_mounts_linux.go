//go:build linux

package guestprotocol

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/shapehost/shapebox/internal/androidruntime"
)

// Linux mount IDs are local to each inventory. Device numbers and filesystem
// options, not IDs, bind the guest mounts to their container projections.
type androidMount struct {
	id, parent, device, root, target, options string
	fs, source, super                         string
	rw                                        bool
}

type androidMounts map[string]androidMount

var mountNumber = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

func readAndroidMounts(raw []byte) (androidMounts, bool) {
	if len(raw) == 0 || len(raw) > MaxFrame {
		return nil, false
	}
	rows := make(androidMounts)
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		// Unicode whitespace is path data. Only ASCII spaces delimit fields.
		f := strings.Split(line, " ")
		sep := slices.Index(f, "-")
		if sep < 6 || len(f) != sep+4 || slices.Contains(f, "") || strings.ContainsAny(line, "\x00\r\t") {
			return nil, false
		}
		major, minor, ok := strings.Cut(f[2], ":")
		if !ok || !mountNumber.MatchString(major) || !mountNumber.MatchString(minor) ||
			!mountNumber.MatchString(f[0]) || !mountNumber.MatchString(f[1]) || f[0] == "0" || rows[f[0]].id != "" ||
			!filepath.IsAbs(f[4]) || filepath.Clean(f[4]) != f[4] || strings.Contains(f[4], "\\") {
			return nil, false
		}
		options := strings.Split(f[5], ",")
		rw := slices.Contains(options, "rw")
		if rw == slices.Contains(options, "ro") {
			return nil, false
		}
		rows[f[0]] = androidMount{id: f[0], parent: f[1], device: f[2], root: f[3], target: f[4], options: f[5], rw: rw,
			fs: f[sep+1], source: f[sep+2], super: f[sep+3]}
	}
	return rows, true
}

// Only single-valued targets can anchor a view. Android legitimately stacks
// procfs, devpts and linkerconfig mounts, so do not index by target alone.
func (rows androidMounts) one(target string) androidMount {
	var found androidMount
	for _, m := range rows {
		if m.target == target {
			if found.id != "" {
				return androidMount{}
			}
			found = m
		}
	}
	return found
}

func (m androidMount) writable() bool {
	options := strings.Split(m.super, ",")
	return m.rw && slices.Contains(options, "rw") && !slices.Contains(options, "ro")
}

func (m androidMount) matchesGraph(c androidContainer) bool {
	var upper, work string
	for _, option := range strings.Split(m.super, ",") {
		key, value, _ := strings.Cut(option, "=")
		switch key {
		case "upperdir":
			if upper != "" || value == "" {
				return false
			}
			upper = value
		case "workdir":
			if work != "" || value == "" {
				return false
			}
			work = value
		}
	}
	return upper != "" && work != "" && upper == c.GraphDriver.Data["UpperDir"] && work == c.GraphDriver.Data["WorkDir"]
}

// The flattened modules in androidruntime.ImageID. A different image needs
// its own reviewed layout. These are mounts of the existing root overlay.
const androidApexModules = `
adbd adservices appsearch art btservices configinfrastructure conscrypt
devicelock extservices healthfitness i18n ipsec media media.swcodec
mediaprovider neuralnetworks ondevicepersonalization os.statsd permission
resolv rkpd runtime scheduling sdkext tethering tzdata uwb virt wifi`

// installedAndroidViews recognizes the complete, single-user boot layout
// of the pinned image. It never adds a Docker bind or a third persistent
// disk. Only the returned mount IDs may pass as additional writable views.
func installedAndroidViews(guest []byte, rows androidMounts, c androidContainer, p AndroidProfile) map[string]bool {
	host, ok := readAndroidMounts(guest)
	if !ok || !p.Valid() || p.ImageID != androidruntime.ImageID || c.Image != p.ImageID || !androidDigest.MatchString(c.ID) {
		return nil
	}
	graph := c.GraphDriver.Data
	layer := filepath.Dir(graph["MergedDir"])
	if filepath.Dir(layer) != "/data/runtime/docker/overlay2" || !androidDigest.MatchString(filepath.Base(layer)) ||
		graph["UpperDir"] != layer+"/diff" || graph["WorkDir"] != layer+"/work" || graph["MergedDir"] != layer+"/merged" {
		return nil
	}
	root, data := rows.one("/"), rows.one("/data")
	merged := host.one(c.GraphDriver.Data["MergedDir"])
	disk := host.one("/data")
	if merged.fs != "overlay" || merged.source != "overlay" || merged.root != "/" || !merged.writable() ||
		merged.device != root.device || merged.super != root.super || merged.parent != disk.id ||
		disk.fs != "ext4" || disk.source != p.DataDevice || disk.root != "/" || !disk.writable() ||
		disk.device != data.device || disk.device == root.device || data.parent != root.id {
		return nil
	}
	for _, target := range []string{"/etc/hostname", "/etc/hosts", "/etc/resolv.conf"} {
		file := rows.one(target)
		if file.parent != root.id || !file.writable() || file.super != data.super {
			return nil
		}
	}
	// The root, /data and Docker-generated files are also checked by the
	// common validator. Verify the parent mounts inside this namespace.
	apex, mirror, mnt := rows.one("/apex"), rows.one("/data_mirror"), rows.one("/mnt")
	for _, m := range []androidMount{apex, mirror, mnt} {
		if !m.tmpfs(root.id, "/") {
			return nil
		}
	}
	proc := rows[rows.one("/proc/sys/fs/binfmt_misc").parent]
	sys := rows.one("/sys")
	baseProc := rows[proc.parent]
	if proc.target != "/proc" || proc.fs != "proc" || proc.root != "/" || proc.source != "proc" ||
		baseProc.target != "/proc" || baseProc.fs != "proc" || baseProc.parent != root.id ||
		sys.fs != "sysfs" || sys.root != "/" || sys.source != "sysfs" || sys.parent != root.id {
		return nil
	}
	views := make(map[string]bool)
	// A bind keeps its underlying device, filesystem and superblock options.
	bind := func(base androidMount, from, to string, parent androidMount) bool {
		m := rows.one(to)
		if m.device != base.device || m.fs != base.fs || m.source != base.source || m.super != base.super ||
			m.root != from || !m.writable() || m.parent != parent.id {
			return false
		}
		views[m.id] = true
		return true
	}
	if !bind(root, "/system/etc", "/etc", root) ||
		!bind(root, "/system/apex/com.android.vndk.current", "/apex/com.android.vndk.v34", apex) {
		return nil
	}
	for _, module := range strings.Fields(androidApexModules) {
		target := "/apex/com.android." + module
		if !bind(root, "/system"+target, target, apex) {
			return nil
		}
	}
	format := rows.one("/proc/sys/fs/binfmt_misc")
	if format.root != "/" || format.fs != "binfmt_misc" || format.source != "binfmt_misc" || !format.writable() {
		return nil
	}
	views[format.id] = true

	for _, v := range []struct {
		from, to string
		parent   androidMount
	}{
		{".empty", "/proc/vmallocinfo", proc},
		{".empty", "/sys/power/state", sys},
		{"user", "/data_mirror/data_ce/null", mirror},
		{"user_de", "/data_mirror/data_de/null", mirror},
		{"misc_ce", "/data_mirror/misc_ce/null", mirror},
		{"misc_de", "/data_mirror/misc_de/null", mirror},
		{"misc/profiles/cur", "/data_mirror/cur_profiles", mirror},
		{"misc/profiles/ref", "/data_mirror/ref_profiles", mirror},
		{"data", "/data/user/0", data},
		{"data", "/data_mirror/data_ce/null/0", rows.one("/data_mirror/data_ce/null")},
		{"media", "/mnt/pass_through/0/emulated", mnt},
	} {
		if !bind(data, "/android/"+v.from, v.to, v.parent) {
			return nil
		}
	}

	// Android mirrors one emulated-storage filesystem into four views.
	// Require its backing media path above and both data-disk binds beneath
	// every view. A filesystem named fuse alone establishes none of this.
	user := rows.one("/mnt/user/0/emulated")
	for _, v := range []struct{ parent, root, suffix string }{
		{"/mnt", "/", "/user/0/emulated"},
		{"/mnt/installer", "/user", "/0/emulated"},
		{"/mnt/androidwritable", "/user", "/0/emulated"},
		{"/storage", "/user/0", "/emulated"},
	} {
		parent := rows.one(v.parent)
		parentID := root.id
		if v.root == "/user" {
			parentID = mnt.id
		}
		if !parent.tmpfs(parentID, v.root) || parent.device != mnt.device {
			return nil
		}
		f := rows.one(v.parent + v.suffix)
		if f.parent != parent.id || f.root != "/" || f.fs != "fuse" || f.source != "/dev/fuse" ||
			f.device != user.device || !strings.HasPrefix(f.device, "0:") || f.device == root.device || f.device == mnt.device ||
			f.options != "rw,nosuid,nodev,noexec,noatime" || f.super != "rw,lazytime,user_id=0,group_id=0,allow_other" {
			return nil
		}
		views[f.id] = true
		for _, name := range []string{"data", "obb"} {
			suffix := "/0/Android/" + name
			if !bind(data, "/android/media"+suffix, f.target+suffix, f) {
				return nil
			}
		}
	}
	// No other mount may shadow the recognized views, even a read-only
	// or temporary one. The two tmpfs parents are also checked above.
	for _, m := range rows {
		if views[m.id] || m.target == "/mnt/installer" || m.target == "/mnt/androidwritable" {
			continue
		}
		for _, prefix := range []string{"/apex/", "/data_mirror/", "/mnt/", "/storage/"} {
			if strings.HasPrefix(m.target, prefix) {
				return nil
			}
		}
	}
	return views
}

func (m androidMount) tmpfs(parent, root string) bool {
	return m.parent == parent && m.root == root && m.fs == "tmpfs" && m.source == "tmpfs" && m.writable()
}
