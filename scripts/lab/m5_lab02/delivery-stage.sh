# lab02 QGA payload (mutating, one send per WHAT): stage the reviewed node-agent
# delivery wrapper (scripts/lab/checkpoint_transition_delivery.py) for deliver.sh.
# Prepend:
#   TOOL8=<first 8 hex of the pinned wrapper SHA-256>  DAY=<YYYYMMDD of this staging>
#   WHAT=dir    creates the root 0700 /opt/agents-cloud-lab/m5-delivery-$TOOL8-$DAY
#   WHAT=seal   (after upload.py placed checkpoint_transition_delivery.py in it), also
#               TOOL_SHA=<full 64 hex pin; must start with TOOL8>: makes the wrapper root
#               0400, checks its hash, proves it imports under `python3 -I`, creates
#               the empty root 0700 inputs/ and runs/, and prints the node facts that
#               deliver.sh needs (node unit digest, running node-agent digest)
# Refuses (exit 2, nothing changed) on a malformed value, another host, an existing
# target (dir) or an already sealed directory (seal). The wrapper is the whole
# closure: it imports no local module.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
case "${WHAT-}" in
  dir) [ -z "${TOOL_SHA+x}" ] || refuse 'TOOL_SHA applies only to WHAT=seal' ;;
  seal)
    [[ ${TOOL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
    [ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8' ;;
  *) refuse 'WHAT must be prepended as dir or seal' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-delivery-$TOOL8-$DAY
T=$S/checkpoint_transition_delivery.py
NODE_UNIT=/etc/systemd/system/agents-cloud-node.service
umask 077
if [ "$WHAT" = dir ]; then
  { [ -e "$S" ] || [ -L "$S" ]; } && refuse "$S already exists"
  mkdir -m 0700 "$S" || refuse "cannot create $S"
  stat -c '%U:%G %a %n' "$S"
  echo delivery_stage_dir_created
  exit 0
fi
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 delivery directory"
{ [ -e "$S/runs" ] || [ -L "$S/runs" ] || [ -e "$S/inputs" ] || [ -L "$S/inputs" ]; } && refuse "$S is already sealed"
shopt -s dotglob nullglob
for f in "$S"/*; do
  [ "${f##*/}" = checkpoint_transition_delivery.py ] || refuse "unexpected file ${f##*/}"
done
shopt -u dotglob nullglob
[ -f "$T" ] && [ ! -L "$T" ] && [ "$(stat -c %h "$T")" = 1 ] || refuse 'checkpoint_transition_delivery.py is missing or not a single-link regular file'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - >/dev/null 2>&1 || refuse 'delivery wrapper hash differs from TOOL_SHA'
set -e
chown root:root "$T"
chmod 0400 "$T"
echo "$TOOL_SHA  $T" | sha256sum -c --strict -
# The wrapper must import with no script-directory, user-site or environment path.
python3 -I -B "$T" --help > /dev/null
echo delivery_wrapper_imports_isolated
mkdir -m 0700 "$S/inputs" "$S/runs"
stat -c '%U:%G %a %s %n' "$S" "$T" "$S/inputs" "$S/runs"
set +e
echo "node_unit_sha256=$(sha256sum < "$NODE_UNIT" | cut -c1-64)"
pid=$(systemctl show -p MainPID --value agents-cloud-node.service)
if [ -n "$pid" ] && [ "$pid" != 0 ]; then
  echo "node_main_exe=$(readlink "/proc/$pid/exe")"
  echo "node_main_exe_sha256=$(sha256sum < "/proc/$pid/exe" | cut -c1-64)"
fi
echo "node_dropins=[$(systemctl show -p DropInPaths --value agents-cloud-node.service)]"
echo delivery_stage_sealed
