echo "## step 8 before reboot $(date -u +%FT%TZ)"
test ! -e /var/run/reboot-required && echo no-reboot-required
journalctl -b --no-pager -o cat | grep -ioE 'agents[-_ ]?cloud[A-Za-z0-9/_-]*' | sort | uniq -c
findmnt -no ID,UUID --target /var/lib/shapebox
cat /proc/sys/kernel/random/boot_id
systemctl reboot
