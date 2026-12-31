//go:build linux && integration && ins01vm && (!ins01cycle || !ins01eligible || !ins01launch)

package main

const ins01InstallerEnabled = false

func dispatchINS01Installer([]string) bool { return false }
