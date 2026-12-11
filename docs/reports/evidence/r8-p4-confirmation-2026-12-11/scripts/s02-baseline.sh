install -d -m 0700 /root/drill
test -s /root/drill/lib.sh   # the runbook blocks, copied verbatim (lib.sh in the evidence directory)
. /root/drill/lib.sh
echo "## step 2 clean-host baseline $(date -u +%FT%TZ)"
test ! -e /var/run/reboot-required && echo no-reboot-required
hostname
systemctl list-unit-files --no-legend --no-pager | grep -iE 'agents[-_ ]?cloud|shapebox'
getent passwd | grep -iE 'agents[-_ ]?cloud|shapebox'
getent group  | grep -iE 'agents[-_ ]?cloud|shapebox'
ls -d /etc/*shapebox* /opt/*shapebox* /var/lib/*shapebox* /run/*shapebox* 2>/dev/null
sweep baseline
echo "## mounts.txt"; cat $D/sweep-baseline/mounts.txt
uname -r; systemctl --version | head -1; . /etc/os-release; echo $PRETTY_NAME
