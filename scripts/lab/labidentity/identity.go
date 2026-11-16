// Package labidentity restricts lab-only tools to the two reviewed outer VMs.
package labidentity

import (
	"os"
	"strings"
)

func Valid(host, uuid string) bool {
	expected := map[string]string{"agents-cloud-m0-01": "7d884427-4524-4109-a73b-fc847229a72d", "agents-cloud-m0-02": "cb9d447f-5fc1-4e42-9358-4db0d7925d83"}[host]
	return expected != "" && strings.ToLower(strings.TrimSpace(uuid)) == expected
}

func Allowed() bool {
	host, err := os.Hostname()
	if err != nil || os.Geteuid() != 0 {
		return false
	}
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	return err == nil && Valid(host, string(uuid))
}
