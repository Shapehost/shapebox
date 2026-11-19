# lab02 QGA payload (read-only): the independent post-teardown observation of the
# fresh-cycle 2 teardown of the 19 November installation
# (docs/runbooks/m3-lab02-fresh-cycle.md, section "Fresh-cycle 2 teardown"),
# committed so its hash can be recorded. It does not use the teardown tool. Prepend:
#   DB=keep|drop   the database decision (H2) passed to plan
#   CP_ID=<n>      the control-plane account's UID (= GID) from the plan output's
#                  control_plane_account (the cp-prepare receipt; 987 on 19 November)
# Each line is labelled; the expected values are in the runbook. The final line
# summarises `absent_failures=<n>` for the paths that must be gone.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${DB-}" in keep|drop) ;; *) refuse 'DB must be prepended as keep or drop' ;; esac
[[ ${CP_ID-} =~ ^[1-9][0-9]{2}$ ]] || refuse 'CP_ID must be prepended as the 3-digit system ID from the plan output'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
date -u +%FT%TZ
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo '== units (expect not-found/inactive)'
systemctl show -p Id,LoadState,ActiveState agents-cloud-control-plane.service agents-cloud-node.service agents-cloud-helper.service agents-cloud-network.service | grep -v '^$'
echo '== 18443 listeners (expect none)'
ss -ltnH '( sport = :18443 )'
echo '== paths (expect absent)'
n=0
for p in /etc/agents-cloud /etc/agents-cloud-input /etc/agents-cloud-services /opt/agents-cloud /opt/agents-cloud-input /opt/agents-cloud-services \
  /var/lib/agents-cloud-m3 /var/lib/agents-cloud-m3-ca /var/lib/agents-cloud-m3-forward /var/lib/agents-cloud-node \
  /var/lib/agents-cloud/service-agent /var/lib/agents-cloud/service-install /var/lib/agents-cloud/service-network \
  /var/lib/agents-cloud/m3-desktop-runtime /opt/agents-cloud-lab/m3-install-f18bcf15-20261119 \
  /etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf /etc/systemd/system/multi-user.target.wants/agents-cloud-control-plane.service \
  /run/agents-cloud-helper /run/credentials/agents-cloud-node.service /run/user/999; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo "PRESENT $p"; n=$((n+1)); else echo "absent $p"; fi
done
echo '== anchors (expect root 0700)'
stat -c '%U:%G %a %n' /etc/.agents-cloud-recovery-m3-20261119 /opt/.agents-cloud-recovery-m3-20261119 \
  /var/lib/.agents-cloud-recovery-m3-20261119 /var/lib/agents-cloud/.recovery-m3-20261119 2>&1
echo '== inputs left in place (expect present)'
stat -c '%U:%G %a %n' /opt/agents-cloud-lab/release-m3-85718976-20261119/extracted \
  /var/lib/agents-cloud/desktop-images/candidate-tdhzf2wX 2>&1
echo '== accounts (expect nothing)'
getent passwd ac-m3-forward agents-cloud-cp agents-cloud 999 "$CP_ID" 61002
getent group ac-m3-forward agents-cloud-cp agents-cloud 988 "$CP_ID" 61002
echo '== forwarding and firewall (expect 0, empty, 0, no ac*)'
echo "ip_forward=$(cat /proc/sys/net/ipv4/ip_forward)"
nft list ruleset
echo "iptables_rules=$(iptables-save | grep -c '^-A')"
ip netns list
echo '== sshd'
sshd -t && echo sshd_t_ok
sshd -T -C user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22 | sha256sum
echo "== database (DB=$DB: keep lists ac_m3_dcaab8a3b8ff, drop lists nothing)"
runuser -u postgres -- psql -XAtc "select datname from pg_database where datname like 'ac_m3_%'"
runuser -u postgres -- psql -XAtc "select rolname from pg_roles where rolname like 'ac_m3_%'"
D=/opt/agents-cloud-lab/m3-teardown-20261119/state/database.dump
sha256sum "$D"
echo "dump_table_data=$(pg_restore --list "$D" | grep -c 'TABLE DATA public')"
echo '== unrelated services (MainPID unchanged from the plan)'
systemctl show -p Id,MainPID agents-cloud-local-object-store.service postgresql@16-main.service | grep -v '^$'
echo '== /run (sshd present, user 999 absent)'
ls -ld /run/sshd /run/user/999 2>&1
echo '== VMM (expect none)'
ps -eo pid,user,args | grep -E '[f]irecracker|[j]ailer' || echo no_vmm
echo "absent_failures=$n"
