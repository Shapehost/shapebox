set -u
echo "## host preparation $(date -u +%FT%TZ)"
hostnamectl set-hostname shapebox-drill-04; hostname
mkfs.xfs -q -m reflink=1 /dev/vdb && echo mkfs-rc=$?
install -d -m 0700 -o root -g root /var/lib/shapebox
echo 'UUID='"$(blkid -s UUID -o value /dev/vdb)"' /var/lib/shapebox xfs defaults,prjquota 0 2' >> /etc/fstab
systemctl daemon-reload; mount /var/lib/shapebox; chmod 0700 /var/lib/shapebox
findmnt -no SOURCE,FSTYPE,OPTIONS,TARGET --target /var/lib/shapebox
xfs_info /var/lib/shapebox | grep -o 'reflink=[01]'
stat -c '%U:%G %a %n' /var/lib/shapebox
echo test > /var/lib/shapebox/.r && cp --reflink=always /var/lib/shapebox/.r /var/lib/shapebox/.r2 && echo reflink-copy-ok; rm -f /var/lib/shapebox/.r /var/lib/shapebox/.r2
ls -A /var/lib/shapebox | wc -l
test -c /dev/kvm && echo kvm-present; stat -fc %T /sys/fs/cgroup
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null && apt-get -y -q full-upgrade >/root/apt-upgrade.log 2>&1; echo full-upgrade-rc=$?
apt-get install -y -q postgresql-16 bpftrace python3 busybox-static >/root/apt-install.log 2>&1; echo install-rc=$?
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer 2>&1
ls /var/run/reboot-required 2>&1
