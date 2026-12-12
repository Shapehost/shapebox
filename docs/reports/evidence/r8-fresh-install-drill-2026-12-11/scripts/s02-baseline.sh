install -d -m 0700 /root/drill
cat > /root/drill/lib.sh < lib.sh   # the evidence directory's lib.sh, written verbatim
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
