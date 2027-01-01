//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import "github.com/shapehost/shapebox/internal/serviceinstall"

const ins01InstallerEnabled = true

func dispatchINS01Installer(args []string) bool {
	if len(args) != 1 || args[0] != "installed-upgrade-child" {
		return false
	}
	var role ins01PrivateRoles
	keys, err := role.create()
	if err != nil {
		return false
	}
	defer role.close()
	return serviceinstall.INS01RunInstaller(args, keys, role.open) == nil
}
