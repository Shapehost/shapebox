package hostruntime

import (
	"maps"
	"os"
	"strings"
	"testing"
)

// Reuse the successful launch evidence. A subsequent inspection must read
// every boundary again. These ordinary files model procfs and cgroupfs,
// without creating a namespace, moving a task or changing the host.
func TestRuntimeIsolationRecheckGuard(t *testing.T) {
	const status = "Uid:\t81 81 81 81\nGid:\t82 82 82 82\nSeccomp:\t2\n"
	for _, name := range []string{"unchanged", "seccomp", "uid", "gid", "new_thread", "unreadable_thread", "jail", "netns", "host_netns", "membership", "memory.max", "pids.max", "cpu.max", "boot"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			proc, cg, jail, ns := root+"/101", root+"/cg", root+"/jail", root+"/net"
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, value string) { t.Helper(); check(os.WriteFile(path, []byte(value), 0600)) }
			for _, dir := range []string{proc + "/task/101", proc + "/task/102", proc + "/ns", cg, jail} {
				check(os.MkdirAll(dir, 0700))
			}
			p := Profile{UID: 81, GID: 82}
			limits := runtimeCgroupLimits(p.RuntimeShape())
			for key, value := range limits {
				write(cg+"/"+key, value+"\n")
			}
			write(cg+"/cgroup.procs", "101\n")
			write(ns, "")
			check(os.Symlink(ns, proc+"/ns/net"))
			check(os.Symlink(jail, proc+"/root"))
			write(proc+"/task/101/status", status)
			worker := proc + "/task/102/status"
			write(worker, status)
			evidence := Evidence{GuestBootID: "11111111-2222-4333-8444-555555555555"}
			inspect := func() error { return verifyRuntime(proc, jail, cg, ns, p, &evidence) }
			check(inspect())
			if evidence.RuntimeUID != p.UID || evidence.SeccompMode != 2 || !evidence.ChrootVerified || !evidence.NetworkNamespaceVerified || !evidence.CgroupVerified || !maps.Equal(limits, evidence.CgroupLimits) {
				t.Fatal("missing initial isolation evidence")
			}
			switch name {
			case "unchanged":
				check(inspect())
				return
			case "seccomp":
				write(worker, strings.Replace(status, "Seccomp:\t2", "Seccomp:\t0", 1))
			case "uid":
				write(worker, strings.Replace(status, "81 81", "81 0", 1))
			case "gid":
				write(worker, strings.Replace(status, "82 82", "82 0", 1))
			case "new_thread":
				check(os.Mkdir(proc+"/task/103", 0700))
				write(proc+"/task/103/status", strings.Replace(status, "Seccomp:\t2", "Seccomp:\t1", 1))
			case "unreadable_thread":
				check(os.Remove(worker))
			case "jail":
				check(os.Remove(proc + "/root"))
				check(os.Symlink(root, proc+"/root"))
			case "netns":
				check(os.Remove(proc + "/ns/net"))
				write(proc+"/ns/net", "")
			case "host_netns":
				check(os.Remove(ns))
				check(os.Symlink("/proc/self/ns/net", ns))
			case "membership":
				write(cg+"/cgroup.procs", "1101\n")
			case "boot":
				evidence.GuestBootID = ""
			default:
				write(cg+"/"+name, "max\n")
			}
			if inspect() == nil {
				t.Fatal("accepted stale isolation evidence")
			}
		})
	}
}
