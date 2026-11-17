//go:build !linux && !darwin

package main

func statFilesystem(string) (filesystemStat, bool) { return filesystemStat{}, false }
