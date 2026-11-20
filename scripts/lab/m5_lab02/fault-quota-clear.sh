# lab02 QGA payload (MODE=apply: mutating, repeatable until it succeeds, then refuses;
# MODE=verify: read-only): removes the M5 G4 predecessor fault that
# fault-quota-set.sh put on <workspace>/fleet/<OWNER>
# (docs/runbooks/m5-g4-predecessor-fault.md, runbook F.3; send it right after the
# resume, whatever its result).
# Prepend:
#   CHECKPOINT=<32 hex>  OWNER=<32 hex>  the same values as fault-quota-set.sh
#   MODE=apply|verify    verify prints the comparison below and writes nothing
# Refuses (exit 2) unless fault-quota-set.sh's record for CHECKPOINT exists and
# names OWNER, the lab filesystem is the one fault-quota-set.sh checked (mounted at
# MNT, the workspace's parent), and the owner directory is the same inode (number
# and birth time) it recorded. Apply refuses once the record is
# marked cleared. Apply removes the project limit and restores the owner
# directory's recorded project ID and flags (each step is idempotent), then
# requires, byte for byte or exactly:
# - the owner directory's fsxattr xflags and projid lines equal the recorded ones;
# - its direct children equal the recorded set (a new direct child would have
#   inherited the project ID);
# - project PROJECT has no row in the quota report: no limit, and no block or inode
#   anywhere on the filesystem still carries the project ID;
# - statfs on the owner directory reports the whole filesystem again (same total
#   blocks as the workspace), which is what the helper's space check reads.
# Only then it writes <record>/cleared and prints fault_quota_cleared; otherwise it
# prints each difference and exits 1.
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
STATE=/opt/agents-cloud-lab/m5-g4-fault
PROJECT=46104
O=$WS/fleet/$OWNER
REC=$STATE/$CHECKPOINT
for tool in findmnt losetup xfs_io xfs_quota python3 stat; do
  command -v "$tool" >/dev/null 2>&1 || refuse "$tool is not installed"
done
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "mode=$MODE checkpoint=$CHECKPOINT owner=$OWNER project=$PROJECT"

# --- the record ---
[ -d "$STATE" ] && [ ! -L "$STATE" ] && [ "$(stat -c '%u %a' "$STATE")" = '0 700' ] || refuse "$STATE is not a root 0700 directory"
[ -d "$REC" ] && [ ! -L "$REC" ] && [ "$(stat -c '%u %a' "$REC")" = '0 700' ] || refuse "no fault record $REC"
for f in record owner.fsxattr owner.children; do
  [ -f "$REC/$f" ] && [ ! -L "$REC/$f" ] || refuse "the fault record lacks $f"
done
field() { sed -n "s/^$1=//p" "$REC/record"; }
[ "$(field checkpoint)" = "$CHECKPOINT" ] && [ "$(field owner)" = "$OWNER" ] && [ "$(field owner_dir)" = "$O" ] && [ "$(field project)" = "$PROJECT" ] \
  || refuse 'the fault record names another checkpoint, owner or project'
[ "$MODE" = apply ] && [ -e "$REC/cleared" ] && refuse "$REC is already cleared"
recorded_projid=$(sed -n 's/^fsxattr\.projid = \([0-9]*\)$/\1/p' "$REC/owner.fsxattr")
recorded_flags=$(sed -n 's/^fsxattr\.xflags = \(0x[0-9a-f]*\) .*/\1/p' "$REC/owner.fsxattr")
[[ $recorded_projid =~ ^[0-9]+$ ]] && [[ $recorded_flags =~ ^0x[0-9a-f]+$ ]] || refuse 'the recorded fsxattr is unreadable'

# --- the lab filesystem and the same owner inode ---
[ "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("workspace"))' "$PROFILE" 2>/dev/null)" = "$WS" ] \
  || refuse "the smoke profile workspace is not $WS"
mnt=$(findmnt -n -r -o TARGET,FSTYPE,SOURCE,OPTIONS --mountpoint "$MNT" 2>/dev/null)
[ "$(printf '%s\n' "$mnt" | grep -c .)" = 1 ] || refuse "$MNT is not a mount point"
read -r m_target m_type m_source m_options <<<"$mnt"
[ "$m_target" = "$MNT" ] && [ "$m_type" = xfs ] || refuse "$MNT is not an XFS mount ($m_type)"
case ",$m_options," in *,prjquota,*) ;; *) refuse "$MNT is not mounted with prjquota" ;; esac
[[ $m_source =~ ^/dev/loop[0-9]+$ ]] && [ "$(losetup -n -O BACK-FILE "$m_source" 2>/dev/null)" = "$IMAGE" ] || refuse "$MNT is not the loop mount of $IMAGE"
[ "$(findmnt -n -r -o TARGET -T "$WS" 2>/dev/null)" = "$MNT" ] && [ "$(findmnt -n -r -o TARGET -T "$O" 2>/dev/null)" = "$MNT" ] || refuse "$O is not on the $MNT mount"
[ -d "$O" ] && [ ! -L "$O" ] && [ "$(stat -c '%i:%W' "$O")" = "$(field owner_ino_birth)" ] || refuse "$O is not the recorded inode"

xattr() { xfs_io -r -c stat "$1" 2>/dev/null | grep -E '^fsxattr\.(xflags|projid) = '; }
statfs() { stat -f -c '%T %s %S %a %b' "$1"; }
phase=$(python3 -I -c 'import json,sys; o=json.load(open(sys.argv[1])); print("version=%s phase=%s revision=%s resume=%d runtime=%d" % (o.get("version"), o.get("phase"), o.get("revision"), o.get("resume") is not None, o.get("runtime") is not None))' \
  "$O/checkpoint-artifacts/$CHECKPOINT.ownership.json" 2>/dev/null || echo unreadable)
echo "ownership $phase"
echo "statfs_before ws=$(statfs "$WS") owner=$(statfs "$O")"
echo "owner_fsxattr_before $(xattr "$O" | tr '\n' ' ')"

if [ "$MODE" = apply ]; then
  xfs_quota -x -c "limit -p bsoft=0 bhard=0 $PROJECT" "$MNT" || echo 'step_failed: limit removal'
  if [ $((recorded_flags & 0x200)) = 0 ]; then p=-P; else p=+P; fi
  xfs_io -c "chattr $p" -c "chproj $recorded_projid" "$O" || echo 'step_failed: owner fsxattr restore'
fi

# --- the comparison ---
ok=1
current=$(xattr "$O")
if [ "$current" = "$(cat "$REC/owner.fsxattr")" ]; then echo 'owner_fsxattr=restored'; else echo "owner_fsxattr=differs now: $(tr '\n' ' ' <<<"$current")"; ok=0; fi
children=$(python3 -I -c 'import os,sys; print("\n".join(sorted(os.listdir(sys.argv[1]))))' "$O")
if [ "$children" = "$(cat "$REC/owner.children")" ]; then
  echo 'owner_children=unchanged'
else
  ok=0
  for c in $(comm -13 "$REC/owner.children" - <<<"$children"); do echo "owner_child_added=$c $(xattr "$O/$c" | tr '\n' ' ')"; done
  for c in $(comm -23 "$REC/owner.children" - <<<"$children"); do echo "owner_child_removed=$c"; done
fi
report=$(xfs_quota -x -c 'report -p -b -i -N -n' "$MNT" 2>&1) || { echo "quota_report_failed: $report"; ok=0; }
row=$(grep "^#$PROJECT " <<<"$report")
if [ -z "$row" ]; then echo "project_$PROJECT=absent"; else echo "project_$PROJECT=present $row"; ok=0; fi
read -r _ _ _ _ ws_blocks <<<"$(statfs "$WS")"
read -r _ _ _ _ o_blocks <<<"$(statfs "$O")"
echo "statfs_after ws=$(statfs "$WS") owner=$(statfs "$O")"
if [ "$o_blocks" = "$ws_blocks" ]; then echo 'owner_statfs=whole_filesystem'; else echo 'owner_statfs=still_limited'; ok=0; fi

if [ "$MODE" = verify ]; then
  if [ "$ok" = 1 ]; then echo 'fault_quota_state=clear'; else echo 'fault_quota_state=set_or_partial'; fi
  [ -e "$REC/cleared" ] && echo 'record=cleared'
  exit 0
fi
if [ "$ok" = 1 ]; then
  : > "$REC/cleared"
  echo 'fault_quota_cleared'
  exit 0
fi
echo 'fault_quota_clear_incomplete: differences above; do not rerun F.3; report them'
exit 1
