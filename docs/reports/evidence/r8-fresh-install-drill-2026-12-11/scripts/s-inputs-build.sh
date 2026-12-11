ls -l /usr/bin/busybox; findmnt -no OPTIONS /run
cat > /root/inputs-work/build2.sh <<'FEOF'
set -euo pipefail
echo "## guest image build $(date -u +%FT%TZ)"
D=/var/lib/shapebox/drill-inputs
cp /root/inputs-work/guest-image-build.sh (a copy of the first drill's guest-image-build.sh) /run/drill-guest-image-build.sh
install -m 0755 /root/release/bin/guest-agent /run/drill-guest-agent
# Build in a private tmpfs over /root so no build tree (it holds guest-side R9 names) lands on a host disk.
unshare --mount --propagation private bash -c 'mount -t tmpfs -o size=8g,mode=0700 tmpfs /root && bash /run/drill-guest-image-build.sh /run/drill-guest-agent /run/drill-guest-out'
install -m 0444 /run/drill-guest-out/linux-root.ext4 $D/linux-root.ext4
install -m 0444 /run/drill-guest-out/linux-data.ext4 $D/linux-data.ext4
cat /run/drill-guest-out/requested-package-pins.txt
rm -rf /run/drill-guest-out /run/drill-guest-agent /run/drill-guest-image-build.sh
cd $D && sha256sum *
ls -la $D
echo INPUTS_DONE
FEOF
nohup setsid bash /root/inputs-work/build2.sh > /root/inputs-work/build2.log 2>&1 < /dev/null &
sleep 20; cat /root/inputs-work/build2.log
