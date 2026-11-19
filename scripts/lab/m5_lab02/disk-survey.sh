# lab02 QGA payload (read-only): where lab02's disk space goes, for the M5 sizing
# question (docs/reports/m5-lab02-disk-sizing-2026-11-19.md, part B). Nothing is
# prepended. Send it once through the UUID-pinned QGA runner, as the other M5
# payloads are sent.
#
# It prints sizes and paths only:
# - every real filesystem (df in bytes, human units and inodes; tmpfs separately),
#   the mount table of ext2/3/4, xfs, btrfs and vfat (target, source, type and
#   options), block devices (lsblk -b: name, size, type, filesystem, serial,
#   mount points), loop devices with their backing files, swap;
# - for every XFS mount: xfs_info geometry, the project-quota state and the
#   project-quota report (IDs and block counts; G4 needs project 46104 unused);
# - the systemd journal's disk usage;
# - du -x of the root filesystem's top-level directories, then bounded
#   du -x --max-depth summaries (largest first) of /var/lib, the data XFS
#   (/var/lib/agents-cloud), /opt, /srv, /home, /root, /var/log, /var/cache,
#   /tmp, /var/tmp, /usr, /boot and, when present, Docker, containerd,
#   PostgreSQL and snapd; allocated and apparent totals for the data XFS and
#   /opt/agents-cloud-lab (a sparse image shows as apparent > allocated);
# - every teardown recovery anchor (/etc, /opt, /var/lib
#   /.agents-cloud-recovery-* and /var/lib/agents-cloud/.recovery-*): mode,
#   owner, allocated and apparent totals and a depth-2 du;
# - every *.dump file below /opt/agents-cloud-lab and the anchors (size,
#   allocated 512-byte blocks, mode, owner, path);
# - every regular file over 256 MiB on the root filesystem and the real mounts
#   (size, allocated 512-byte blocks, path).
#
# It reads no file contents: du, find and stat read metadata only; the cat and
# cut calls read the identity files and /proc/uptime. It writes nothing (no
# file, no unit, no mount, no quota change: xfs_quota runs only `state` and
# `report`). Names pass through a printable-ASCII (and tab) filter and every line is cut
# to 300 characters; every section is bounded and says how many lines it
# dropped; each du/find runs under a 300 s timeout and prints its exit status
# (124 = timed out). du counts a reflinked extent once per file, so du totals
# on a reflink XFS can exceed df's used figure; df is the authority for free
# space.
set -u
refuse() { echo "refused: $*"; exit 2; }
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
export LC_ALL=C
REAL='-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs'
clean() { tr -c '\n\t -~' '?' | cut -c1-300; }
bounded() { awk -v n="$1" 'NR<=n{print} END{if(NR>n)print "lines_truncated="NR-n}'; }
usable_dir() {
  if [ -L "$1" ]; then echo "$2=$1 symlink"; return 1; fi
  if [ ! -d "$1" ]; then echo "$2=$1 absent"; return 1; fi
  return 0
}
tree() {
  usable_dir "$1" tree || return 0
  echo "tree=$1 depth=$2 on=$(findmnt -n -o TARGET,FSTYPE -T "$1" 2>/dev/null | head -n 1 | clean)"
  timeout 300 du -x -k --max-depth="$2" "$1" 2>/dev/null | sort -S 32M -k1,1 -rn | clean | bounded "$3"
  echo "du_status=${PIPESTATUS[0]}"
}
totals() {
  usable_dir "$1" totals || return 0
  allocated=$(timeout 300 du -x -k -s "$1" 2>/dev/null | cut -f1)
  apparent=$(timeout 300 du -x -k -s --apparent-size "$1" 2>/dev/null | cut -f1)
  echo "totals=$1 allocated_kib=${allocated:-unreadable} apparent_kib=${apparent:-unreadable}" | clean
}

date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "uptime_seconds=$(cut -d ' ' -f1 /proc/uptime)"
{
echo ===FILESYSTEMS
df -B1 -T $REAL 2>&1 | clean | bounded 40
echo ===FILESYSTEMS-HUMAN
df -hT $REAL 2>&1 | clean | bounded 40
echo ===INODES
df -iT $REAL 2>&1 | clean | bounded 40
echo ===TMPFS
df -B1 -T -t tmpfs -t devtmpfs 2>&1 | clean | bounded 30
echo ===MOUNTS
findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS -t ext2,ext3,ext4,xfs,btrfs,vfat 2>&1 | clean | bounded 40
echo ===BLOCK-DEVICES
lsblk -b -o NAME,SIZE,TYPE,FSTYPE,SERIAL,MOUNTPOINTS 2>&1 | clean | bounded 60
echo ===LOOP-DEVICES
losetup -l -n -O NAME,SIZELIMIT,OFFSET,BACK-FILE 2>&1 | clean | bounded 20
echo ===SWAP
swapon --show --bytes 2>&1 | clean | bounded 10
echo ===XFS
xfs_mounts=$(findmnt -rn -o TARGET -t xfs 2>/dev/null | clean | head -n 8)
set -f
for m in $xfs_mounts; do
  echo "xfs=$m"
  xfs_info "$m" 2>&1 | clean | bounded 12
  xfs_quota -x -c 'state -p' "$m" 2>&1 | clean | bounded 12
  xfs_quota -x -c 'report -p -n -b -N' "$m" 2>&1 | clean | bounded 20
done
set +f
echo ===JOURNAL
journalctl --disk-usage 2>&1 | clean | bounded 3
echo ===ROOT-FS-TOP
for d in /bin /boot /etc /home /lib /opt /root /sbin /snap /srv /tmp /usr /var; do
  usable_dir "$d" top || continue
  echo "top=$d kib=$(timeout 300 du -x -k -s "$d" 2>/dev/null | cut -f1)" | clean
done
echo ===TREES
tree /var/lib 3 60
tree /var/lib/agents-cloud 3 60
tree /opt 3 50
tree /srv 3 20
tree /home 3 20
tree /root 2 20
tree /var/log 3 30
tree /var/cache 2 20
tree /tmp 2 15
tree /var/tmp 2 15
tree /usr 1 20
tree /boot 1 10
tree /var/lib/docker 2 20
tree /var/lib/containerd 2 20
tree /var/lib/postgresql 3 20
tree /var/lib/snapd 2 15
totals /var/lib/agents-cloud
totals /opt/agents-cloud-lab
echo ===ANCHORS
anchors=0
for a in /etc/.agents-cloud-recovery-* /opt/.agents-cloud-recovery-* /var/lib/.agents-cloud-recovery-* /var/lib/agents-cloud/.recovery-*; do
  [ -e "$a" ] || [ -L "$a" ] || continue
  anchors=$((anchors + 1))
  [ "$anchors" -le 24 ] || continue
  usable_dir "$a" anchor || continue
  echo "anchor=$a mode=$(stat -c '%a %U:%G' "$a" 2>/dev/null)" | clean
  totals "$a"
  timeout 300 du -x -k --max-depth=2 "$a" 2>/dev/null | sort -S 32M -k1,1 -rn | clean | bounded 25
  echo "du_status=${PIPESTATUS[0]}"
done
echo "anchors_total=$anchors"
echo ===DUMPS
roots=()
for r in /opt/agents-cloud-lab /etc/.agents-cloud-recovery-* /opt/.agents-cloud-recovery-* /var/lib/.agents-cloud-recovery-* /var/lib/agents-cloud/.recovery-*; do
  if [ -d "$r" ] && [ ! -L "$r" ]; then roots+=("$r"); fi
done
if [ ${#roots[@]} -gt 0 ]; then
  timeout 300 find "${roots[@]}" -xdev -maxdepth 5 -type f -name '*.dump' -printf '%s %b %m %u %p\n' 2>/dev/null | sort -S 32M -k1,1 -rn | clean | bounded 30
  echo "find_status=${PIPESTATUS[0]}"
else
  echo "dump_roots=none"
fi
echo ===LARGE-FILES
roots=()
real_mounts=$(findmnt -rn -o TARGET -t ext2,ext3,ext4,xfs,btrfs 2>/dev/null | clean | head -n 16)
set -f
for r in /boot /etc /home /opt /root /srv /tmp /usr /var $real_mounts; do
  if [ "$r" != / ] && [ -d "$r" ] && [ ! -L "$r" ]; then roots+=("$r"); fi
done
set +f
if [ ${#roots[@]} -gt 0 ]; then
  timeout 300 find "${roots[@]}" -xdev -type f -size +256M -printf '%s %b %p\n' 2>/dev/null | sort -S 32M -k1,1 -rn | uniq | clean | bounded 60
  echo "find_status=${PIPESTATUS[0]}"
fi
echo ===END
} 2>&1 | bounded 1600
