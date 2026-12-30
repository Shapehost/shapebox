package serviceinstall

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func TestFrozenUpgradeGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"empty node", "absent node", "service group", "node service gid", "slice service gid", "smoke freeze gid", "foreign child gid", "inode mismatch", "unpinned", "invalid digest",
		"request missing", "helper thawed", "supervisor thawed", "persistent thawed", "smoke thawed",
		"child request", "slice freezing", "node frozen", "threaded", "foreign supervisor", "foreign worker",
		"unexpected child", "canceled", "missing inventory", "inventory error",
		"late cancel", "late request cleared", "late thaw", "late foreign process", "late replacement",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			groups := [7]hostruntime.ResourceCgroup(f.e.Generation.ResourceEnvelope.Cgroups)
			proc := upgradeHelperProcess{8501, 10, f.e.Generation.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			dir := t.TempDir()
			root, err := os.Open(dir)
			journalOK(t, err)
			defer root.Close()
			helper := dir + helperMemoryCgroup
			control := nodeMemoryCgroup
			if name == "absent node" {
				control = ""
			}
			write := func(path, value string) { journalOK(t, os.WriteFile(path, []byte(value), 0644)) }
			makeGroup := func(group hostruntime.ResourceCgroup) {
				path := dir + group.Path
				journalOK(t, os.Mkdir(path, 0755))
				write(path+"/memory.max", group.MemoryMax+"\n")
				write(path+"/memory.swap.max", group.MemorySwapMax+"\n")
				write(path+"/cgroup.type", "domain\n")
				// Only the parent requests freezing. Empty descendants also
				// report completion of the inherited freeze.
				request, frozen, populated, members := "0", "0", "0", ""
				switch group.Path {
				case "/system.slice":
					populated = "1"
				case helperMemoryCgroup:
					request, frozen, populated = "1", "1", "1"
				case helperMemoryCgroup + "/supervisor":
					frozen, populated, members = "1", "1", strconv.Itoa(proc.pid)+"\n"
				case helperMemoryCgroup + "/persistent", helperMemoryCgroup + "/smoke":
					frozen = "1"
				}
				write(path+"/cgroup.freeze", request+"\n")
				write(path+"/cgroup.events", "populated "+populated+"\nfrozen "+frozen+"\n")
				write(path+"/cgroup.procs", members)
			}
			for _, group := range groups[1:] {
				if group.Path != nodeMemoryCgroup || control != "" {
					makeGroup(group)
				}
			}
			var st unix.Stat_t
			journalOK(t, unix.Stat(helper, &st))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			inventory := func(context.Context) error {
				calls++
				switch name {
				case "inventory error":
					return os.ErrPermission
				case "late cancel":
					cancel()
				case "late request cleared":
					write(helper+"/cgroup.freeze", "0\n")
				case "late thaw":
					write(helper+"/cgroup.events", "populated 1\nfrozen 0\n")
				case "late foreign process":
					write(helper+"/supervisor/cgroup.procs", "8501\n8502\n")
				case "late replacement":
					// Keep the old directory alive to guarantee a distinct inode.
					journalOK(t, os.Rename(helper+"/supervisor", dir+"/old"))
					makeGroup(groups[5])
				}
				return nil
			}
			switch name {
			case "service group", "smoke freeze gid", "foreign child gid":
				setDelegatedHelperFixture(t, helper)
				if name == "smoke freeze gid" {
					journalOK(t, os.Chown(helper+"/smoke/cgroup.freeze", 0, 0))
				}
				if name == "foreign child gid" {
					journalOK(t, os.Chown(helper+"/persistent", 0, 1))
				}
			case "node service gid":
				journalOK(t, os.Chown(dir+nodeMemoryCgroup, 0, int(GID)))
			case "slice service gid":
				journalOK(t, os.Chown(dir+"/system.slice", 0, int(GID)))
			case "inode mismatch":
				st.Ino++
			case "unpinned":
				proc.executable.Ino = 0
			case "invalid digest":
				proc.digest = ""
			case "request missing":
				write(helper+"/cgroup.freeze", "0\n")
			case "helper thawed":
				write(helper+"/cgroup.events", "populated 1\nfrozen 0\n")
			case "supervisor thawed":
				write(helper+"/supervisor/cgroup.events", "populated 1\nfrozen 0\n")
			case "persistent thawed", "smoke thawed":
				write(helper+"/"+strings.TrimSuffix(name, " thawed")+"/cgroup.events", "populated 0\nfrozen 0\n")
			case "child request":
				write(helper+"/smoke/cgroup.freeze", "1\n")
			case "slice freezing":
				write(dir+"/system.slice/cgroup.freeze", "1\n")
			case "node frozen":
				write(dir+nodeMemoryCgroup+"/cgroup.events", "populated 0\nfrozen 1\n")
			case "threaded":
				write(helper+"/supervisor/cgroup.type", "threaded\n")
			case "foreign supervisor":
				write(helper+"/supervisor/cgroup.procs", "8502\n")
			case "foreign worker":
				write(helper+"/smoke/cgroup.procs", "8502\n")
			case "unexpected child":
				journalOK(t, os.Mkdir(helper+"/extra", 0755))
			case "canceled":
				cancel()
			case "missing inventory":
				inventory = nil
			}
			err = reviewFrozenUpgradeGroups(ctx, root, groups, uint64(st.Dev), st.Ino, proc, control, inventory)
			want, count := error(ErrRecoveryRequired), 0
			if name == "empty node" || name == "absent node" || name == "service group" {
				want, count = nil, 1
			} else if strings.HasPrefix(name, "late ") || name == "inventory error" {
				count = 1
			}
			if err != want || calls != count {
				t.Fatalf("got %v and %d inventory calls, want %v and %d", err, calls, want, count)
			}
		})
	}
}
