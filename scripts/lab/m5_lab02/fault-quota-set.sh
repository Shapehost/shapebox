# lab02 QGA payload (MODE=apply: mutating, one-shot; MODE=verify: read-only): the M5
# G4 predecessor fault (docs/runbooks/m5-g4-predecessor-fault.md, runbook F.2, under
# the amended M5-H4). Puts a temporary XFS project quota on exactly one fleet
# machine directory, <workspace>/fleet/<OWNER>, so that the helper's post-claim
# space check refuses the next resume while its pre-claim fleet check still passes:
#   pre-claim  fleet_capacity: statfs(<workspace>), needs (reserved disk + 768) MiB
#              (internal/hostruntime/fleet_checkpoint.go:211-225, fleet_linux.go:33-38)
#   post-claim checkpointSpace: statfs(<workspace>/fleet/<OWNER>), needs
#              Bavail >= (memory_mib + disk_mib + 64) MiB / Bsize + 1
#              (internal/hostruntime/checkpoint_backend_linux.go:107-121)
# XFS answers statfs on a PROJINHERIT directory from its project quota, so a hard
# limit of half that need on the owner directory alone refuses after the claim.
# Prepend:
#   CHECKPOINT=<32 hex>  the checkpoint ID from E.4
#   OWNER=<32 hex>       its manifest's source.disk_owner_operation_id (observe-ownership.sh)
#   MODE=apply|verify    verify runs every check below and prints the plan; it writes nothing
# Refuses (exit 2) before any change unless all of these hold:
# - the installed smoke profile's workspace is exactly WS below, a directory (not a
#   mount point) on the filesystem mounted at its parent MNT (the installer
#   data_dir): an rw XFS mounted with prjquota from a loop device whose backing file
#   is exactly IMAGE (the G3 lab filesystem); the owner directory is on it too;
# - <WS>/fleet/<OWNER> is a root 0700 directory that holds this checkpoint's
#   ownership record and manifest, the manifest names OWNER, no other fleet
#   directory holds the checkpoint, and the record is version 1, source_exited,
#   with no resume (F.1);
# - MNT, WS, the owner directory and its checkpoint-artifacts and persistent-checkpoints
#   are project 0 without PROJINHERIT, and project PROJECT has no usage or limit;
# - WS has at least (2 x need + 768) MiB available (the source checkpoint's and the
#   attempt's fleet shares plus 768 MiB: necessary for fleet_capacity to pass);
# - no fault record exists for CHECKPOINT and no other record is uncleared.
# Apply records the owner directory's exact fsxattr lines, inode and direct
# children under STATE/<CHECKPOINT>, then sets the project and the limit, and
# checks both statfs predicates. Undo with fault-quota-clear.sh.
set -u
export LC_ALL=C
refuse() { echo "refused: $*"; exit 2; }
[[ ${CHECKPOINT-} =~ ^[0-9a-f]{32}$ ]] || refuse 'CHECKPOINT must be prepended as 32 lowercase hex'
[[ ${OWNER-} =~ ^[0-9a-f]{32}$ ]] || refuse 'OWNER must be prepended as 32 lowercase hex'
case "${MODE-}" in apply|verify) ;; *) refuse 'MODE must be prepended as apply or verify' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
MNT=/var/lib/agents-cloud/m5-desktop-runtime
WS=$MNT/workspace
IMAGE=/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs
PROFILE=/etc/agents-cloud-services/smoke-profile.json
LAB=/opt/agents-cloud-lab
STATE=$LAB/m5-g4-fault
PROJECT=46104
O=$WS/fleet/$OWNER
REC=$STATE/$CHECKPOINT
for tool in findmnt losetup xfs_io xfs_quota python3 stat; do
  command -v "$tool" >/dev/null 2>&1 || refuse "$tool is not installed"
done
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "mode=$MODE checkpoint=$CHECKPOINT owner=$OWNER project=$PROJECT"

# --- records ---
[ -d "$LAB" ] && [ ! -L "$LAB" ] && [ "$(stat -c '%u' "$LAB")" = 0 ] || refuse "$LAB is not a root directory"
if [ -e "$STATE" ] || [ -L "$STATE" ]; then
  [ -d "$STATE" ] && [ ! -L "$STATE" ] && [ "$(stat -c '%u %a' "$STATE")" = '0 700' ] || refuse "$STATE is not a root 0700 directory"
  [ -e "$REC" ] || [ -L "$REC" ] && refuse "$REC already exists (one fault per checkpoint)"
  for other in "$STATE"/*; do
    [ -e "$other" ] || continue
    [ -e "$other/cleared" ] || refuse "an uncleared fault record exists: $other"
  done
fi

# --- the lab filesystem ---
[ "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("workspace"))' "$PROFILE" 2>/dev/null)" = "$WS" ] \
  || refuse "the smoke profile workspace is not $WS"
mnt=$(findmnt -n -r -o TARGET,FSTYPE,SOURCE,OPTIONS --mountpoint "$MNT" 2>/dev/null)
[ "$(printf '%s\n' "$mnt" | grep -c .)" = 1 ] || refuse "$MNT is not a mount point"
read -r m_target m_type m_source m_options <<<"$mnt"
[ "$m_target" = "$MNT" ] && [ "$m_type" = xfs ] || refuse "$MNT is not an XFS mount ($m_type)"
case ",$m_options," in *,rw,*) ;; *) refuse "$MNT is not mounted rw" ;; esac
case ",$m_options," in *,prjquota,*) ;; *) refuse "$MNT is not mounted with prjquota (enforced project quota)" ;; esac
[[ $m_source =~ ^/dev/loop[0-9]+$ ]] || refuse "$MNT is not on a loop device ($m_source)"
[ "$(losetup -n -O BACK-FILE "$m_source" 2>/dev/null)" = "$IMAGE" ] || refuse "$m_source is not backed by $IMAGE"
echo "mount=$m_target type=$m_type source=$m_source backing=$IMAGE"

# --- the machine directory ---
[ -d "$O" ] && [ ! -L "$O" ] && [ "$(stat -c '%u %a' "$O")" = '0 700' ] || refuse "$O is not a root 0700 directory"
[ -d "$WS" ] && [ ! -L "$WS" ] && [ "$(stat -c '%u %a' "$WS")" = '0 700' ] || refuse "$WS is not a root 0700 directory"
[ "$(findmnt -n -r -o TARGET -T "$WS" 2>/dev/null)" = "$MNT" ] || refuse "$WS is not on the $MNT mount (it must be a directory on it, not its own mount)"
[ "$(findmnt -n -r -o TARGET -T "$O" 2>/dev/null)" = "$MNT" ] || refuse "$O is not on the $MNT mount"
facts=$(python3 -I - "$WS" "$OWNER" "$CHECKPOINT" <<'PY' 2>&1
import glob, json, os, sys
ws, owner, checkpoint = sys.argv[1:4]
artifacts = os.path.join(ws, 'fleet', owner, 'checkpoint-artifacts')
held = glob.glob(os.path.join(ws, 'fleet', '*', 'checkpoint-artifacts', checkpoint + '.ownership.json'))
if held != [os.path.join(artifacts, checkpoint + '.ownership.json')]:
    sys.exit('checkpoint held by %d fleet directories, not exactly by %s' % (len(held), owner))
def load(path):
    if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > 1 << 20:
        sys.exit('not a bounded regular file: ' + path)
    try:
        with open(path) as f:
            doc = json.load(f)
    except ValueError:
        sys.exit('not JSON: ' + path)
    if not isinstance(doc, dict):
        sys.exit('not a JSON object: ' + path)
    return doc
o = load(os.path.join(artifacts, checkpoint + '.ownership.json'))
m = load(os.path.join(artifacts, checkpoint, 'manifest.json'))
r, s = m.get('resources') or {}, m.get('source') or {}
if o.get('checkpoint_id') != checkpoint or m.get('checkpoint_id') != checkpoint or s.get('disk_owner_operation_id') != owner:
    sys.exit('ownership or manifest does not name this checkpoint and owner')
mem, disk = r.get('memory_mib'), r.get('disk_mib')
if type(mem) is not int or type(disk) is not int or not 0 < mem <= 1 << 20 or not 0 < disk <= 1 << 22:
    sys.exit('manifest resources out of range')
print('need_mib=%d version=%s phase=%s revision=%s resume=%d' % (mem + disk + 64, o.get('version'), o.get('phase'), o.get('revision'), o.get('resume') is not None))
PY
) || refuse "checkpoint: $facts"
echo "$facts"
need=$(sed -n 's/^need_mib=\([0-9]*\) .*/\1/p' <<<"$facts")
case "$facts" in *' version=1 phase=source_exited revision=1 resume=0') ;; *) refuse 'the ownership record is not version 1, source_exited, revision 1, without resume (F.1)' ;; esac
limit=$((need / 2))

xattr() { xfs_io -r -c stat "$1" 2>/dev/null | grep -E '^fsxattr\.(xflags|projid) = '; }
untagged() {
  local x flags
  x=$(xattr "$1")
  flags=$(sed -n 's/^fsxattr\.xflags = \(0x[0-9a-f]*\) .*/\1/p' <<<"$x")
  [ -n "$flags" ] && [ $((flags & 0x200)) = 0 ] && grep -qx 'fsxattr.projid = 0' <<<"$x"
}
for d in "$MNT" "$WS" "$O" "$O/checkpoint-artifacts" "$O/persistent-checkpoints"; do
  [ -d "$d" ] && [ ! -L "$d" ] || refuse "$d is not a directory"
  untagged "$d" || refuse "$d is not project 0 without PROJINHERIT"
done
report=$(xfs_quota -x -c 'report -p -b -i -N -n' "$MNT" 2>&1) || refuse "xfs_quota report failed: $report"
grep -q "^#$PROJECT " <<<"$report" && refuse "project $PROJECT already has usage or a limit"

statfs() { stat -f -c '%T %s %S %a' "$1"; }
read -r ws_type ws_bsize ws_frsize ws_avail <<<"$(statfs "$WS")"
[ "$ws_type" = xfs ] && [ "$ws_bsize" = "$ws_frsize" ] && [ "$ws_bsize" -gt 0 ] || refuse "unexpected statfs on $WS"
floor=$(((2 * need + 768) * 1048576))
echo "statfs_before ws=$(statfs "$WS") owner=$(statfs "$O")"
echo "need_mib=$need limit_mib=$limit fleet_floor_bytes=$floor ws_available_bytes=$((ws_avail * ws_bsize))"
[ $((ws_avail * ws_bsize)) -ge "$floor" ] || refuse "$WS has less than 2 x need + 768 MiB available: fleet_capacity would refuse before the claim"

if [ "$MODE" = verify ]; then
  echo "would_set owner=$O project=$PROJECT bhard_mib=$limit"
  echo 'fault_quota_set_verified'
  exit 0
fi

umask 077
incomplete() { echo "step_failed: $*"; echo 'fault_quota_set_incomplete: run fault-quota-clear.sh MODE=apply now'; exit 1; }
if [ ! -d "$STATE" ]; then mkdir -m 0700 "$STATE" || refuse "cannot create $STATE"; fi
mkdir -m 0700 "$REC" || refuse "cannot create $REC"
# The inode number and birth time bind the directory; the device number does not
# (a loop device can be attached under another minor after a reboot).
printf 'checkpoint=%s\nowner=%s\nowner_dir=%s\nowner_ino_birth=%s\nproject=%s\nneed_mib=%s\nlimit_mib=%s\n' \
  "$CHECKPOINT" "$OWNER" "$O" "$(stat -c '%i:%W' "$O")" "$PROJECT" "$need" "$limit" > "$REC/record" || refuse 'cannot write the record'
xattr "$O" > "$REC/owner.fsxattr" && [ "$(grep -c . "$REC/owner.fsxattr")" = 2 ] || refuse 'cannot record the owner fsxattr'
xfs_io -r -c stat "$O" > "$REC/owner.stat" || refuse 'cannot record the owner stat'
python3 -I -c 'import os,sys; print("\n".join(sorted(os.listdir(sys.argv[1]))))' "$O" > "$REC/owner.children" || refuse 'cannot record the owner children'
: > "$REC/set.started" || refuse 'cannot write set.started'
xfs_io -c "chproj $PROJECT" -c 'chattr +P' "$O" || incomplete 'owner project'
xfs_quota -x -c "limit -p bhard=${limit}m $PROJECT" "$MNT" || incomplete 'project limit'

# --- the two predicates, as the helper computes them ---
read -r o_type o_bsize o_frsize o_avail <<<"$(statfs "$O")"
read -r ws_type ws_bsize ws_frsize ws_avail <<<"$(statfs "$WS")"
echo "statfs_after ws=$(statfs "$WS") owner=$(statfs "$O")"
echo "owner_fsxattr $(xattr "$O" | tr '\n' ' ')"
ok=1
[ "$o_type" = xfs ] && [ "$o_avail" -lt $((need * 1048576 / o_bsize + 1)) ] || { echo 'check_failed: checkpointSpace would pass on the owner directory'; ok=0; }
[ $((ws_avail * ws_bsize)) -ge "$floor" ] || { echo 'check_failed: the workspace lost the fleet floor'; ok=0; }
xattr "$O" | grep -qx "fsxattr.projid = $PROJECT" || { echo 'check_failed: owner project not set'; ok=0; }
if [ "$ok" = 1 ]; then
  : > "$REC/set.done"
  echo 'fault_quota_set'
  exit 0
fi
incomplete 'predicates'
