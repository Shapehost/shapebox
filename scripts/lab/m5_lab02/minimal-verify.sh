# lab02 QGA payload (read-only): verify a freshly built minimal Linux candidate
# without mounting it, and print the values the G3 pin PR needs (M5 runbook B.3).
# Prepend:
#   CANDIDATE=candidate-XXXXXXXX   (the builder's "Build directory:" basename)
#   AGENT_SHA=<64 hex>             (release A's bin/guest-agent)
# Exit 0 only if every `check_ok` line printed: builder exit 0; root 0700; no
# builder unit or mount; every SHA256SUMS row, including network-tool-versions.txt;
# the SHA256SUMS agent row and the agent embedded in root.ext4 equal AGENT_SHA;
# root.ext4/data.ext4 are 2 GiB/1 GiB; the manifest (every key but `inputs`) is
# exactly the unqualified --network-rebind build of the pinned snapshot; the
# guest-agent unit runs with --firecracker-network-rebind and the network profile
# file is exact; guest-file-stream is enabled and no preview unit exists; the
# guest commands the G8 continuity probe and the helper's probes use exist; the
# Ubuntu base signature and the three snapshot InRelease files verify against the
# host's distribution keyrings.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${CANDIDATE-} =~ ^candidate-[A-Za-z0-9]{8}$ ]] || refuse 'CANDIDATE must be prepended as candidate-XXXXXXXX'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
case $CANDIDATE in
  candidate-YtRcg9uJ|candidate-G8jvIrWf|candidate-qlJGLlkO|candidate-10iAnDk6|candidate-I8YA49M5)
    refuse "$CANDIDATE is a 16 November candidate (older guest agent, or a failed build)" ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
C=/var/lib/agents-cloud/linux-images/$CANDIDATE
[ -d "$C" ] && [ ! -L "$C" ] || refuse "$C missing"
R=$C/root.ext4
# build-manifest.json without `inputs`; equal to CANDIDATE_MANIFEST in scripts/lab/m5_lab02_install.py.
MANIFEST='{"base_url": "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.5-base-amd64.tar.gz", "data_bytes": 1073741824, "network_rebind_profile": {"capability": "network-rebind-v1", "dns": "1.1.1.1", "initial_rebind_sequence": 0, "interface": "eth0", "ipv6_disabled": true, "version": 1}, "qualified": false, "reproducibility_verified": false, "root_bytes": 2147483648, "snapshot_url": "https://snapshot.ubuntu.com/ubuntu/20261111T000000Z", "source_date_epoch": 1794355200, "version": 1}'
PROFILE='{"version":1,"interface":"eth0","capability":"network-rebind-v1","dns":"1.1.1.1","ipv6_disabled":true,"initial_rebind_sequence":0}'
EXEC='ExecStart=/usr/local/bin/guest-agent --port=1024 --firecracker-shutdown --firecracker-network-rebind'
# bash, coreutils, systemd-run/systemctl: m5_continuity.py (G8); busybox: the helper's guest probes.
TOOLS='/usr/bin/bash /usr/bin/systemd-run /usr/bin/systemctl /usr/bin/sha256sum /usr/bin/mkfifo /usr/bin/date /usr/bin/sleep /usr/bin/sync /usr/bin/mv /usr/bin/rm /usr/bin/mkdir /usr/bin/cat /usr/bin/busybox'
fail=0
check() { if "$@"; then echo "check_ok $CHECK"; else echo "check_FAILED $CHECK"; fail=1; fi; }
CHECK=builder_exit_0 check test "$(cat "$C/exit-code" 2>/dev/null)" = 0
CHECK=root_0700 check test "$(stat -c '%u:%a' "$C")" = 0:700
CHECK=no_builder_unit_or_mount check sh -c "[ -z \"\$(systemctl list-units --all --no-legend --plain 'agents-cloud-linux-image-*')\" ] && ! findmnt -rn | grep -q '$CANDIDATE'"
CHECK=sha256sums_all check sh -c "cd '$C' && sha256sum -c --quiet --strict SHA256SUMS"
CHECK=sums_network_tools_row check sh -c "awk '\$2==\"network-tool-versions.txt\" || \$2==\"*network-tool-versions.txt\" {f=1} END {exit !f}' '$C/SHA256SUMS'"
CHECK=sums_agent_row check test "$(awk '$2=="guest-agent" || $2=="*guest-agent" {print $1}' "$C/SHA256SUMS")" = "$AGENT_SHA"
CHECK=image_sizes check test "$(stat -c '%s' "$C/root.ext4") $(stat -c '%s' "$C/data.ext4")" = '2147483648 1073741824'
CHECK=embedded_agent check test "$(debugfs -R 'cat /usr/local/bin/guest-agent' "$R" 2>/dev/null | sha256sum | cut -d' ' -f1)" = "$AGENT_SHA"
CHECK=manifest check python3 -I -c 'import json,sys
m=json.load(open(sys.argv[1]))
sys.exit(0 if isinstance(m,dict) and isinstance(m.get("inputs"),dict) and {k:v for k,v in m.items() if k!="inputs"}==json.loads(sys.argv[2]) else 1)' "$C/build-manifest.json" "$MANIFEST"
CHECK=rebind_unit check sh -c "debugfs -R 'cat /etc/systemd/system/guest-agent.service' '$R' 2>/dev/null | grep -qxF -- '$EXEC'"
CHECK=rebind_profile check test "$(debugfs -R 'cat /etc/agents-cloud/network-rebind-profile.json' "$R" 2>/dev/null)" = "$PROFILE"
CHECK=file_stream_enabled check sh -c "debugfs -R 'ls -l /etc/systemd/system/multi-user.target.wants' '$R' 2>/dev/null | grep -q 'guest-file-stream.service'"
CHECK=no_preview_unit check sh -c "debugfs -R 'stat /etc/systemd/system/guest-preview.service' '$R' 2>&1 | grep -q 'File not found'"
for t in $TOOLS; do
  CHECK=guest_tool:$t check sh -c "debugfs -R 'stat $t' '$R' 2>/dev/null | grep -q '^Inode:'"
done
k=/usr/share/keyrings/ubuntu-archive-keyring.gpg
keys="--keyring $k"
for x in /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg /usr/share/keyrings/ubuntu-cdimage-keyring.gpg; do
  if [ -f "$x" ] && [ ! -L "$x" ]; then keys="$keys --keyring $x"; fi
done
CHECK=base_signature check sh -c "gpgv $keys '$C/ubuntu-SHA256SUMS.gpg' '$C/ubuntu-SHA256SUMS' >/dev/null 2>&1"
n=$(find "$C/apt-metadata" -maxdepth 1 -name '*_InRelease' -type f 2>/dev/null | wc -l | tr -d ' ')
echo "snapshot_inrelease_files=$n"
CHECK=snapshot_suites_3 check test "$n" = 3
CHECK=snapshot_signatures check sh -c "for f in '$C'/apt-metadata/*_InRelease; do gpgv --keyring '$k' \"\$f\" >/dev/null 2>&1 || exit 1; done"
echo '== pins for the G3 pin PR'
( cd "$C" && sha256sum root.ext4 data.ext4 build-manifest.json SHA256SUMS build.log )
python3 -I -c 'import json,sys;m=json.load(open(sys.argv[1]));print(json.dumps({k:m[k] for k in sorted(m) if k!="inputs"},sort_keys=True))' "$C/build-manifest.json"
[ "$fail" = 0 ] || { echo CANDIDATE_FAILED; exit 1; }
echo CANDIDATE_OK
