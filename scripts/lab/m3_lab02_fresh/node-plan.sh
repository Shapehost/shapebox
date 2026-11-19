# lab02 QGA payload (writes only the plan file): installer preflight, then
# `vmctl node service-plan`, with the installed vmctl checked in the same payload.
# Prepend:
#   VMCTL_SHA=<64 hex: the new release's bin/vmctl>
# Refuses if the plan file already exists; a failed preflight stops before service-plan. Prints the plan's hash and the fields
# the reviewer confirms before apply (boot enablement, agent pin, qualification,
# forwarding, memory policy, proposed actions). Stop on NeedsReboot.
set -u
refuse() { echo "refused: $*"; exit 2; }
[[ ${VMCTL_SHA-} =~ ^[0-9a-f]{64}$ ]] || refuse 'VMCTL_SHA must be prepended as 64 lowercase hex digits'
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
V=/opt/agents-cloud/bin/vmctl
P=/etc/agents-cloud-input/service-plan.json
echo "$VMCTL_SHA  $V" | sha256sum -c --strict - || refuse 'installed vmctl differs from VMCTL_SHA'
[ -e "$P" ] || [ -L "$P" ] && refuse "$P already exists"
echo '== preflight'
"$V" node install --preflight --config /etc/agents-cloud-input/preflight.json
rc=$?
echo "preflight_exit=$rc"
[ "$rc" = 0 ] || { echo 'preflight failed: stop (no plan written)'; exit "$rc"; }
if [ -e /var/run/reboot-required ]; then echo 'reboot_required: stop'; exit 1; fi
echo '== service-plan'
"$V" node service-plan --config /etc/agents-cloud-input/services.json --output "$P"
rc=$?
echo "plan_exit=$rc"
[ "$rc" = 0 ] || exit "$rc"
stat -c '%a %U %s' "$P"
sha256sum "$P"
python3 -I -c 'import json,sys
p=json.load(open(sys.argv[1]))
c=p["config"]
# enable_service and automatic_qualification are omitempty in the Go plan: absent means false.
print(json.dumps({"plan_sha256":p.get("plan_sha256"),"enable_service":c["installer"].get("enable_service",False),
 "agent":p.get("agent"),"automatic_qualification":p.get("automatic_qualification",False),"forwarding":p.get("forwarding") is not None,
 "resource_policy":c.get("resource_policy"),"reboot_recovery":c.get("reboot_recovery"),"proposed_actions":p.get("proposed_actions")},indent=1,sort_keys=True))' "$P"
