# lab02 QGA payload (read-only): the independent observation after the r4
# teardown of the M5 installed-transition installation (runbook M.6). It does not
# use the teardown tool. Prepend:
#   DB=keep|drop   the database decision (M5-H8) passed to plan
#   CP_ID=<n>      the control-plane account's UID (= GID) from the plan output's
#                  control_plane_account
#   FREE_BEFORE=<bytes>  data_free_bytes_at_plan from the plan output's m5 section
# Each line is labelled; the expected values are in the runbook. The last line is
# `absent_failures=<n>` for the paths, mounts and loop devices that must be gone,
# plus a data XFS that is not the one rw xfs mount of /dev/vdb and an unreadable dump.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${DB-}" in keep|drop) ;; *) refuse 'DB must be prepended as keep or drop' ;; esac
[[ ${CP_ID-} =~ ^[1-9][0-9]{2}$ ]] || refuse 'CP_ID must be prepended as the 3-digit system ID from the plan output'
[[ ${FREE_BEFORE-} =~ ^[0-9]{1,15}$ ]] || refuse 'FREE_BEFORE must be prepended as the plan data_free_bytes_at_plan'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
IMG=/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs
MNT=/var/lib/agents-cloud/m5-desktop-runtime
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
n=0
echo '== units (expect not-found/inactive)'
systemctl show -p Id,LoadState,ActiveState agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service | grep -v '^$'
echo '== drop-ins (expect none)'
for d in /etc/systemd/system /run/systemd/system; do
  for u in agents-cloud-node.service agents-cloud-helper.service; do
    if [ -e "$d/$u.d" ] || [ -L "$d/$u.d" ]; then echo "PRESENT $d/$u.d"; n=$((n+1)); fi
  done
done
echo '== 18443 listeners (expect none)'
ss -ltnH '( sport = :18443 )'
echo '== lab filesystem (expect no mount, no loop device, no image)'
if grep -q " $MNT " /proc/self/mountinfo; then echo "MOUNTED $MNT"; n=$((n+1)); else echo "unmounted $MNT"; fi
loops=$(for b in /sys/block/loop*/loop/backing_file; do [ -f "$b" ] && grep -l -F "$IMG" "$b"; done 2>/dev/null)
if [ -n "$loops" ]; then echo "LOOP $loops"; n=$((n+1)); else echo 'no_loop_for_image'; fi
echo "losetup_j=[$(losetup -j "$IMG" 2>/dev/null)]"
grep -n -F -e "$IMG" -e "$MNT" /etc/fstab && n=$((n+1)) || echo 'fstab_clean'
echo '== data XFS (expect one rw xfs mount of /dev/vdb, free space back)'
grep ' /var/lib/agents-cloud ' /proc/self/mountinfo | awk '{print $5, $9, $10, $6}'
data=$(findmnt -n -o SOURCE,FSTYPE --mountpoint /var/lib/agents-cloud 2>/dev/null)
data_rw=$(findmnt -n -O rw -o TARGET --mountpoint /var/lib/agents-cloud 2>/dev/null | wc -l | tr -d ' ')
if [ "$(echo "$data" | awk '{print $1, $2}')" = '/dev/vdb xfs' ] && [ "$(echo "$data" | wc -l | tr -d ' ')" = 1 ] && [ "$data_rw" = 1 ]; then
  echo 'data_xfs_mounted=1'
else
  echo "DATA_XFS [$data] rw=$data_rw"; n=$((n+1))
fi
free=$(( $(stat -f -c '%a' /var/lib/agents-cloud) * $(stat -f -c '%S' /var/lib/agents-cloud) ))
echo "data_free_bytes=$free plan_free_bytes=$FREE_BEFORE delta=$((free - FREE_BEFORE))"
echo '== paths (expect absent)'
for p in /etc/agents-cloud /etc/agents-cloud-input /etc/agents-cloud-services /opt/agents-cloud /opt/agents-cloud-input /opt/agents-cloud-services \
  /var/lib/agents-cloud-m5-install /var/lib/agents-cloud-m5-ca /var/lib/agents-cloud-m5-forward /var/lib/agents-cloud-node \
  "$MNT" /var/lib/agents-cloud/lab-m5-workspace-fs "$IMG" \
  /opt/agents-cloud-lab/m5-g4-fault /etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf \
  /etc/systemd/system/multi-user.target.wants/agents-cloud-control-plane.service \
  /run/agents-cloud-helper /run/credentials/agents-cloud-node.service /run/user/999; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo "PRESENT $p"; n=$((n+1)); else echo "absent $p"; fi
done
for p in /opt/agents-cloud-lab/m5-install-* /opt/agents-cloud-lab/m5-delivery-* /opt/agents-cloud-lab/m5-handoff-*; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo "PRESENT $p"; n=$((n+1)); fi
done
echo '== anchors (expect root 0700) and the lab filesystem archive'
stat -c '%U:%G %a %n' /etc/.agents-cloud-recovery-m5-20261204 /opt/.agents-cloud-recovery-m5-20261204 \
  /var/lib/.agents-cloud-recovery-m5-20261204 /var/lib/agents-cloud/.recovery-m5-20261204 \
  /var/lib/agents-cloud/.recovery-m5-20261204/lab-fs 2>&1
ls /var/lib/agents-cloud/.recovery-m5-20261204/lab-fs 2>&1
echo '== accounts (expect nothing)'
getent passwd ac-m5-forward agents-cloud-cp agents-cloud 999 "$CP_ID" 61002
getent group ac-m5-forward agents-cloud-cp agents-cloud 988 "$CP_ID" 61002
echo '== forwarding and firewall (expect 0, empty, 0, no ac*)'
echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
nft list ruleset
echo "iptables_rules=$(iptables-save | grep -c '^-A')"
ip netns list
echo '== sshd'
sshd -t && echo sshd_t_ok
echo "== database (DB=$DB: keep lists the ac_m5_ pair, drop lists nothing)"
runuser -u postgres -- psql -XAtc "select datname from pg_database where datname like 'ac_m5_%'"
runuser -u postgres -- psql -XAtc "select rolname from pg_roles where rolname like 'ac_m5_%'"
D=/opt/agents-cloud-lab/m5-teardown-20261204/state/database.dump
sha256sum "$D"
if listing=$(pg_restore --list "$D" 2>&1); then
  echo "dump_table_data=$(printf '%s\n' "$listing" | grep -c 'TABLE DATA public')"
else
  echo "DUMP_UNREADABLE $D"; n=$((n+1))
fi
echo '== unrelated services (MainPID unchanged from the plan)'
systemctl show -p Id,MainPID agents-cloud-local-object-store.service postgresql@16-main.service | grep -v '^$'
echo '== VMM and /dev/kvm (expect none)'
ps -eo pid,user,args | grep -E '[f]irecracker|[j]ailer' || echo no_vmm
echo "absent_failures=$n"
