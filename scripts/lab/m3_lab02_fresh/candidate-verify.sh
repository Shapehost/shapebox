# lab02 QGA payload (read-only): verify a freshly built desktop candidate without
# mounting it, and print the values the install-tool pin PR needs. Prepend:
#   CANDIDATE=candidate-XXXXXXXX   (the builder's "Build directory:" basename)
#   AGENT_SHA=<64 hex>             (the release's bin/guest-agent)
# Exit 0 only if every `check_ok` line printed: builder exit 0, root 0700, every
# SHA256SUMS row, the SHA256SUMS agent row and the agent embedded in root.ext4
# equal AGENT_SHA, the manifest says unqualified linux-desktop 4 GiB/1 GiB,
# guest-file-stream.service is enabled, the snapshot APT indexes are kept,
# `hello` 2.10-3build1 is listed in noble/main and /usr/bin/hello is absent.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${CANDIDATE-} =~ ^candidate-[A-Za-z0-9]{8}$ ]] || refuse 'CANDIDATE must be prepended as candidate-XXXXXXXX'
[[ ${AGENT_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'AGENT_SHA must be prepended as 64 lowercase hex digits'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
C=/var/lib/agents-cloud/desktop-images/$CANDIDATE
[ -d "$C" ] && [ ! -L "$C" ] || refuse "$C missing"
R=$C/root.ext4
L=/var/lib/apt/lists/snapshot.ubuntu.com_ubuntu_20261111T000000Z_dists_noble_main_binary-amd64_Packages
fail=0
check() { if "$@"; then echo "check_ok $CHECK"; else echo "check_FAILED $CHECK"; fail=1; fi; }
CHECK=builder_exit_0 check test "$(cat "$C/exit-code" 2>/dev/null)" = 0
CHECK=root_0700 check test "$(stat -c '%u:%a' "$C")" = 0:700
CHECK=no_builder_unit_or_mount check sh -c "[ -z \"\$(systemctl list-units --all --no-legend --plain 'agents-cloud-desktop-image-*')\" ] && ! findmnt -rn | grep -q '$CANDIDATE'"
CHECK=sha256sums_all check sh -c "cd '$C' && sha256sum -c --quiet --strict SHA256SUMS"
CHECK=sums_agent_row check test "$(awk '$2=="guest-agent" || $2=="*guest-agent" {print $1}' "$C/SHA256SUMS")" = "$AGENT_SHA"
CHECK=embedded_agent check test "$(debugfs -R 'cat /usr/local/bin/guest-agent' "$R" 2>/dev/null | sha256sum | cut -d' ' -f1)" = "$AGENT_SHA"
CHECK=manifest check python3 -I -c 'import json,sys;m=json.load(open(sys.argv[1]));sys.exit(0 if (m.get("qualified") is False and m.get("template")=="linux-desktop" and m.get("root_bytes")==4<<30 and m.get("data_bytes")==1<<30) else 1)' "$C/build-manifest.json"
CHECK=file_stream_enabled check sh -c "debugfs -R 'ls -l /etc/systemd/system/multi-user.target.wants' '$R' 2>/dev/null | grep -q 'guest-file-stream.service'"
n=$(debugfs -R 'ls /var/lib/apt/lists' "$R" 2>/dev/null | tr -s ' ' '\n' | grep -c '^snapshot\.ubuntu\.com_ubuntu_20261111T000000Z_dists_' || true)
echo "apt_snapshot_index_files=$n"
CHECK=apt_indexes_kept check test "$n" -ge 15
CHECK=hello_listed check sh -c "debugfs -R 'cat $L' '$R' 2>/dev/null | awk '/^Package: hello\$/{p=1} p&&/^Version: 2.10-3build1\$/{f=1} p&&/^\$/{exit} END{exit !f}'"
CHECK=hello_absent check sh -c "debugfs -R 'stat /usr/bin/hello' '$R' 2>&1 | grep -q 'File not found'"
echo '== pins for the install-tool pin PR'
( cd "$C" && sha256sum root.ext4 data.ext4 build-manifest.json SHA256SUMS build.log )
python3 -I -c 'import json,sys;m=json.load(open(sys.argv[1]));print({k:m[k] for k in m if k!="inputs"})' "$C/build-manifest.json"
[ "$fail" = 0 ] || { echo CANDIDATE_FAILED; exit 1; }
echo CANDIDATE_OK
