//go:build linux

package nodeteardown

import "golang.org/x/sys/unix"

// ObserveRetainedMarkers lists only the four protected directories, without
// opening their entries. The operator must independently verify the host and
// DATA mount. This point-in-time observation takes no installer lock.
func ObserveRetainedMarkers(data string) (RetainedMarkers, error) {
	if !cleanAbs(data) || data == "/" || data == "/etc" || data == "/opt" || data == "/var/lib" {
		return RetainedMarkers{}, &Refusal{Reason: RefusalUnsafeDataDirectory}
	}
	f, err := openFS("/", 0)
	if err != nil {
		return RetainedMarkers{}, err
	}
	defer f.close()
	return f.observeRetainedMarkers(data)
}

func (f *fsys) observeRetainedMarkers(data string) (RetainedMarkers, error) {
	return retainedMarkers(data, func(dir string) ([]string, error) {
		fd, err := f.openDir(dir)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)
		if dir == data {
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 {
				return nil, &Refusal{Reason: RefusalUnsafeDataDirectory}
			}
		}
		return dirNames(fd, maxListing)
	})
}
