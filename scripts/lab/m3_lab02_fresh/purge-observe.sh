# lab02 QGA payload (read-only): the independent observation of the archived secrets of
# the 19 November installation, before the purge plan and after its apply
# (docs/runbooks/m3-lab02-fresh-cycle.md, section "Purge archived secrets (H3′)"). It does
# not use the purge tool. Prepend:
#   WHEN=before|after
# For every path in the four m3-20261119 anchors it prints kind, owner, mode, links,
# size, inode and sha256 (an enrollment ticket's hash is withheld, as the product never
# publishes it), never contents, and tags each path that the purge allowlist would
# remove (class=...). The 18 November anchors (kept) and the teardown state are
# summarised by path count and a listing digest. The last line is
# `secret_matches=<n>`: the plan's removal count before, 0 after.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHEN-}" in before|after) ;; *) refuse 'WHEN must be prepended as before or after' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "when=$WHEN boot_id=$(cat /proc/sys/kernel/random/boot_id)"
# The purge allowlist (internal/m3purge Secrets), as paths relative to an anchor.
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
    service-agent/identity.json) echo node-identity ;;
    service-agent/.identity-*) case "${1#service-agent/.identity-}" in ''|*[!0-9]*) ;; *) echo node-identity ;; esac ;;
    service-agent/certificate-recovery.json) echo node-certificate-recovery ;;
    service-agent/.certificate-recovery-*) case "${1#service-agent/.certificate-recovery-}" in ''|*[!0-9]*) ;; *) echo node-certificate-recovery ;; esac ;;
    service-agent/certificate-recovery-*.json)
      h=${1#service-agent/certificate-recovery-}; h=${h%.json}
      [ ${#h} = 64 ] && case "$h" in *[!0-9a-f]*) ;; *) echo node-certificate-recovery ;; esac ;;
  esac
}
# One line per path: kind uid:gid mode links size inode sha256 relative-path [class=].
listing() {
  local a=$1 p rel kind sum cls
  find "$a" -xdev -print0 | sort -z | while IFS= read -r -d '' p; do
    rel=${p#"$a"}; rel=${rel#/}; [ -n "$rel" ] || rel=.
    if [ -L "$p" ]; then kind=symlink; elif [ -d "$p" ]; then kind=dir; elif [ -f "$p" ]; then kind=file; else kind=other; fi
    cls=$(class_of "$rel")
    sum=-
    if [ "$kind" = file ]; then
      if [ "$cls" = enrollment-ticket ]; then sum=withheld; else sum=$(sha256sum < "$p"); sum=${sum%% *}; fi
    fi
    printf '%s %s %s %s\n' "$kind" "$(stat -c '%u:%g %a %h %s %i' "$p")" "$sum" "$rel${cls:+ class=$cls}"
  done
}
n=0
echo '== m3-20261119 anchors (purge input; names, identities and hashes only)'
for a in /etc/.agents-cloud-recovery-m3-20261119 /opt/.agents-cloud-recovery-m3-20261119 \
  /var/lib/.agents-cloud-recovery-m3-20261119 /var/lib/agents-cloud/.recovery-m3-20261119; do
  if [ ! -d "$a" ] || [ -L "$a" ]; then echo "MISSING $a"; continue; fi
  echo "-- $a filesystem=$(stat -f -c %T "$a")"
  out=$(listing "$a")
  printf '%s\n' "$out"
  m=$(printf '%s\n' "$out" | grep -c ' class=' || true)
  echo "anchor=$a paths=$(printf '%s\n' "$out" | grep -c .) secret_matches=$m"
  n=$((n + m))
done
echo '== m3-20261118 anchors (H3 = retain; must not change)'
for a in /etc/.agents-cloud-recovery-m3-20261118 /opt/.agents-cloud-recovery-m3-20261118 \
  /var/lib/.agents-cloud-recovery-m3-20261118 /var/lib/agents-cloud/.recovery-m3-20261118; do
  if [ ! -d "$a" ] || [ -L "$a" ]; then echo "absent $a"; continue; fi
  out=$(listing "$a")
  echo "retained=$a paths=$(printf '%s\n' "$out" | grep -c .) listing_sha256=$(printf '%s\n' "$out" | sha256sum | cut -d' ' -f1)"
done
echo '== teardown state (kept; hashes only)'
T=/opt/agents-cloud-lab/m3-teardown-20261119/state
for f in manifest.json complete.json steps/03-forwarding-rollback.done.json steps/06-paths-settled.done.json database.dump; do
  if [ -f "$T/$f" ] && [ ! -L "$T/$f" ]; then
    sum=$(sha256sum < "$T/$f"); echo "${sum%% *} $(stat -c '%u:%g %a %h %s' "$T/$f") $f"
  else
    echo "MISSING $f"
  fi
done
echo "teardown_steps=$(find "$T/steps" -type f | grep -c .)"
echo '== purge state'
P=/opt/agents-cloud-lab/m3-purge-20261119/state
for f in plan.json receipt.json; do
  if [ -f "$P/$f" ] && [ ! -L "$P/$f" ]; then sum=$(sha256sum < "$P/$f"); echo "${sum%% *} $(stat -c '%u:%g %a %s' "$P/$f") $f"; else echo "absent $f"; fi
done
if [ -d "$P/steps" ]; then echo "purge_steps=$(find "$P/steps" -type f | grep -c .)"; else echo 'purge_steps=0'; fi
echo "secret_matches=$n"
