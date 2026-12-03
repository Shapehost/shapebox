# lab02 QGA payload (read-only): the independent observation of the archived
# secrets of one completed r4 M5 teardown, before the M5-H9 purge plan and
# after its apply (docs/runbooks/m5-lab02-installed-transition.md, "M5-H9:
# purge of the archived secrets"). It does not use the purge tool. Prepend:
#   TEARDOWN=m-a|m-b|m-c|m-d   (w6 is pending until its pin PR)
#   WHEN=before|after
# For every path in the teardown's four anchors (lab-fs included) it prints
# kind, owner, mode, links, size (files only), inode and sha256 (an enrollment
# ticket's hash is withheld, as the product never publishes it), never
# contents, and tags each file the purge allowlist would remove (class=...)
# and each kept guest-data record (keep=guest-data). Every other teardown's
# anchor (retained) is summarised stat-only, without reading any content, and
# the teardown state by its records' hashes. The last line is
# `secret_matches=<n>`: the plan's removal count before, 0 after.
set -u
export LC_ALL=C
refuse() { echo "refused: $*"; exit 2; }
case "${TEARDOWN-}" in
m-a) ARCHIVE=m5-20261120; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261120/state ;;
m-b) ARCHIVE=m5-20261122; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261122/state ;;
m-c) ARCHIVE=m5-20261127; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261127/state ;;
m-d) ARCHIVE=m5-20261130; TSTATE=/opt/agents-cloud-lab/m5-teardown-20261130/state ;;
w6) refuse 'the W6 teardown binding is pending (its pin PR fills it after M.6)' ;;
*) refuse 'TEARDOWN must be prepended as m-a, m-b, m-c, m-d or w6' ;;
esac
case "${WHEN-}" in before|after) ;; *) refuse 'WHEN must be prepended as before or after' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "teardown=$TEARDOWN archive=$ARCHIVE when=$WHEN boot_id=$(cat /proc/sys/kernel/random/boot_id)"
# The purge allowlist (internal/m5purge Secrets), as paths relative to an anchor.
class_of() {
  case "$1" in
    control-plane-configuration/private/database-url) echo database-url ;;
    control-plane-configuration/private/server-key.pem) echo server-tls-key ;;
    control-plane-configuration/private/node-ca/ca-key.pem) echo node-issuer-key ;;
    control-plane-configuration/private/execution.key) echo execution-signing-key ;;
    control-plane-configuration/private/bootstrap.token) echo bootstrap-token ;;
    server-ca/ca-key.pem) echo server-ca-key ;;
    input-configuration/ticket|services-configuration/ticket) echo enrollment-ticket ;;
    services-configuration/publication-credentials.json) echo publication-credentials ;;
    lab-fs/service-agent/identity.json) echo node-identity ;;
    lab-fs/service-agent/certificate-recovery.json) echo node-certificate-recovery ;;
    *)
      if [[ $1 =~ ^lab-fs/service-agent/\.identity-[0-9]+$ ]]; then echo node-identity
      elif [[ $1 =~ ^lab-fs/service-agent/(certificate-recovery-[0-9a-f]{64}\.json|\.certificate-recovery-[0-9]+)$ ]]; then echo node-certificate-recovery
      elif [[ $1 =~ ^lab-fs/(workspace|abandoned-[a-z0-9-]+)/([^/]+/)*(memory\.bin|checkpoint-[0-9a-f]{32}-memory\.bin|checkpoint-memory\.bin)$ ]]; then echo guest-memory-image
      elif [[ $1 =~ ^lab-fs/(workspace|abandoned-[a-z0-9-]+)/([^/]+/)*(root|data)\.ext4$ ]]; then echo guest-disk-image
      fi ;;
  esac
}
# Guest and exec data the purge keeps and lists (internal/m5purge keptGuestData).
guest_data() {
  [[ $1 =~ ^lab-fs/(service-agent/guest-(execs|files)/[^/]+\.json|(workspace|abandoned-[a-z0-9-]+)/([^/]+/)*([^/]+\.result\.json|state\.bin))$ ]]
}
kind_of() {
  if [ -L "$1" ]; then echo symlink; elif [ -d "$1" ]; then echo dir; elif [ -f "$1" ]; then echo file; else echo other; fi
}
# One line per path: kind uid:gid mode links size inode sha256 relative-path [class=|keep=].
listing() {
  local a=$1 p rel kind sum cls tag size
  find "$a" -xdev -print0 | sort -z | while IFS= read -r -d '' p; do
    rel=${p#"$a"}; rel=${rel#/}; [ -n "$rel" ] || rel=.
    kind=$(kind_of "$p")
    cls= tag= sum=- size=-
    if [ "$kind" = file ]; then
      cls=$(class_of "$rel")
      if [ -n "$cls" ]; then tag=" class=$cls"; elif guest_data "$rel"; then tag=' keep=guest-data'; fi
      if [ "$cls" = enrollment-ticket ]; then sum=withheld; else sum=$(sha256sum < "$p"); sum=${sum%% *}; fi
      size=$(stat -c %s "$p")
    fi
    printf '%s %s %s %s %s %s%s\n' "$kind" "$(stat -c '%u:%g %a %h' "$p")" "$size" "$(stat -c %i "$p")" "$sum" "$rel" "$tag"
  done
}
# Stat-only: never reads content.
statlist() {
  local a=$1 p rel
  find "$a" -xdev -print0 | sort -z | while IFS= read -r -d '' p; do
    rel=${p#"$a"}; rel=${rel#/}; [ -n "$rel" ] || rel=.
    printf '%s %s %s\n' "$(kind_of "$p")" "$(stat -c '%u:%g %a %h %s %i' "$p")" "$rel"
  done
}
n=0
echo "== $ARCHIVE anchors (purge input; names, identities and hashes only)"
for a in /etc/.agents-cloud-recovery-$ARCHIVE /opt/.agents-cloud-recovery-$ARCHIVE \
  /var/lib/.agents-cloud-recovery-$ARCHIVE /var/lib/agents-cloud/.recovery-$ARCHIVE; do
  if [ ! -d "$a" ] || [ -L "$a" ]; then echo "MISSING $a"; continue; fi
  echo "-- $a filesystem=$(stat -f -c %T "$a")"
  out=$(listing "$a")
  printf '%s\n' "$out"
  m=$(printf '%s\n' "$out" | grep -c ' class=' || true)
  g=$(printf '%s\n' "$out" | grep -c ' keep=guest-data' || true)
  echo "anchor=$a paths=$(printf '%s\n' "$out" | grep -c .) secret_matches=$m guest_data=$g"
  n=$((n + m))
done
echo '== other teardowns'"'"' anchors (retained; stat-only, never read)'
shopt -s nullglob dotglob
for a in /etc/.agents-cloud-recovery-* /opt/.agents-cloud-recovery-* /var/lib/.agents-cloud-recovery-* /var/lib/agents-cloud/.recovery-*; do
  case "$a" in
    /etc/.agents-cloud-recovery-$ARCHIVE|/opt/.agents-cloud-recovery-$ARCHIVE|/var/lib/.agents-cloud-recovery-$ARCHIVE|/var/lib/agents-cloud/.recovery-$ARCHIVE) continue ;;
  esac
  out=$(statlist "$a")
  echo "retained=$a paths=$(printf '%s\n' "$out" | grep -c .) stat_listing_sha256=$(printf '%s\n' "$out" | sha256sum | cut -d' ' -f1)"
done
shopt -u nullglob dotglob
echo '== teardown state (kept; hashes only)'
for f in manifest.json complete.json steps/06-paths-settled.done.json steps/09a-lab-fs-archive.done.json database.dump; do
  if [ -f "$TSTATE/$f" ] && [ ! -L "$TSTATE/$f" ]; then
    sum=$(sha256sum < "$TSTATE/$f"); echo "${sum%% *} $(stat -c '%u:%g %a %h %s' "$TSTATE/$f") $f"
  else
    echo "MISSING $f"
  fi
done
if [ -d "$TSTATE/steps" ]; then echo "teardown_steps=$(find "$TSTATE/steps" -type f | grep -c .)"; else echo 'teardown_steps=0'; fi
echo '== purge state'
P=/opt/agents-cloud-lab/m5-purge-$ARCHIVE/state
for f in plan.json receipt.json; do
  if [ -f "$P/$f" ] && [ ! -L "$P/$f" ]; then sum=$(sha256sum < "$P/$f"); echo "${sum%% *} $(stat -c '%u:%g %a %s' "$P/$f") $f"; else echo "absent $f"; fi
done
if [ -d "$P/steps" ]; then echo "purge_steps=$(find "$P/steps" -type f | grep -c .)"; else echo 'purge_steps=0'; fi
echo "secret_matches=$n"
