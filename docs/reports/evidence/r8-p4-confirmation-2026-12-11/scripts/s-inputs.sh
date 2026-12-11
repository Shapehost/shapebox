set -euo pipefail
echo "## inputs $(date -u +%FT%TZ)"
I=/var/lib/shapebox/drill-inputs
install -d -m 0755 -o root -g root $I
install -d -m 0700 /root/inputs-work; mv /root/guest-image-build.sh /root/inputs-work/; cd /root/inputs-work
curl -sS --fail -L --proto '=https' -o fc.tgz https://github.com/firecracker-microvm/firecracker/releases/download/v1.16.0/firecracker-v1.16.0-x86_64.tgz
printf '%s  fc.tgz\n' bd04e26952d4e158085778c6230a0b383d2619c319182e27eaa9d61a212e92d6 | sha256sum --check
tar -xzf fc.tgz
install -m 0755 release-v1.16.0-x86_64/firecracker-v1.16.0-x86_64 $I/firecracker
install -m 0755 release-v1.16.0-x86_64/jailer-v1.16.0-x86_64 $I/jailer
curl -sS --fail -L --proto '=https' -o $I/vmlinux https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-6.1.155
chmod 0644 $I/vmlinux
printf '%s  %s\n' 9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61 $I/firecracker 86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33 $I/jailer e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2 $I/vmlinux | sha256sum --check
rm -rf fc.tgz release-v1.16.0-x86_64
cat > /root/inputs-work/build.sh <<'FEOF'
set -euo pipefail
echo "## guest image build $(date -u +%FT%TZ)"
D=/var/lib/shapebox/drill-inputs
cp /root/inputs-work/guest-image-build.sh /run/drill-guest-image-build.sh
install -m 0755 /root/release/bin/guest-agent /run/drill-guest-agent
unshare --mount --propagation private bash -c 'mount -t tmpfs -o size=8g,mode=0700 tmpfs /root && bash /run/drill-guest-image-build.sh /run/drill-guest-agent /run/drill-guest-out'
install -m 0444 /run/drill-guest-out/linux-root.ext4 $D/linux-root.ext4
install -m 0444 /run/drill-guest-out/linux-data.ext4 $D/linux-data.ext4
rm -rf /run/drill-guest-out /run/drill-guest-agent /run/drill-guest-image-build.sh
cd $D && sha256sum *
ls -la $D
echo INPUTS_DONE
FEOF
nohup setsid bash /root/inputs-work/build.sh > /root/inputs-work/build.log 2>&1 < /dev/null &
sleep 3; cat /root/inputs-work/build.log
