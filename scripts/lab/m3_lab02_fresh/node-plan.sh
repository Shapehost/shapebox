# lab02 QGA payload (writes only the plan file): installer preflight, then
# `vmctl node service-plan`, with the installed vmctl checked in the same payload.
# Prepend:
#   VMCTL_SHA=<64 hex: the new release's bin/vmctl>
# Refuses if the plan file already exists. Prints the plan's hash and the fields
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
echo "preflight_exit=$?"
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
print(json.dumps({"plan_sha256":p.get("plan_sha256"),"enable_service":c["installer"].get("enable_service"),
 "agent":p.get("agent"),"automatic_qualification":p.get("automatic_qualification"),"forwarding":p.get("forwarding") is not None,
 "resource_policy":c.get("resource_policy"),"reboot_recovery":c.get("reboot_recovery"),"proposed_actions":p.get("proposed_actions")},indent=1,sort_keys=True))' "$P"
