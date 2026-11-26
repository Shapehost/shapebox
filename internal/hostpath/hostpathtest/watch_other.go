//go:build !linux

package hostpathtest

import "testing"

// Without inotify only the tree snapshot detects changes; reads are not seen.
type watcher struct{}

func newWatcher(testing.TB, string) *watcher { return &watcher{} }
func (*watcher) drain(testing.TB) []string   { return nil }
func (*watcher) close()                      {}
