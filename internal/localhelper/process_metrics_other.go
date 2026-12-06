//go:build !linux

package localhelper

func maxOpenFiles() int64 { return -1 }
