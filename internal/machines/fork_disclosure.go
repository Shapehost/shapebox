package machines

import "github.com/ccycv/agents-cloud/internal/androidruntime"

// LinuxForkDisclosure returns a fresh copy of the fixed fork disclosure for
// Linux (non-Android) templates. It has the same shape as the Android
// disclosure. It states current behaviour only: a snapshot is taken from a
// stopped machine, and a restore (snapshot or publication) boots a new machine
// in the same project from a byte-for-byte copy of the root and data disks.
// Before tenant init the pinned guest bootstrap resets only the platform
// identity listed in Reset (guestbootstrap.ResetIdentity). Nothing on the
// disks is scrubbed: application data and credentials are copied (SNP-34; the
// owner decision is still open).
func LinuxForkDisclosure() androidruntime.ForkDisclosure {
	return androidruntime.ForkDisclosure{
		Version: 1,
		Copied: []string{
			"root_and_data_disks",
			"installed_software_and_files",
			"application_data",
			"app_credentials_and_tokens",
			"private_keys_and_user_ssh_keys",
			"application_generated_identifiers",
			"container_and_docker_identity",
		},
		Reset: []string{
			"os_machine_id",
			"hostname",
			"dbus_machine_id",
			"systemd_random_seed",
			"ssh_host_keys",
		},
		Summary: "Forking this Linux machine copies its root and data disks byte for byte, as they were when the machine was stopped: installed software and files, application data and databases, credentials and tokens, private keys and user SSH keys (including authorized_keys), application-generated identifiers and container/Docker identity. Nothing on the disks is scrubbed. Before any tenant code runs, only the platform identity of the guest is reset (machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys). The fork is a new machine in the same project with its own machine ID; the node assigns its network attachment when it starts, and memory and running processes are not copied. The fork and its source can hold the same credentials and sessions; rotate or revoke them where that matters.",
	}
}
