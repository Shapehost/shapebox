# lab02 QGA payload (mutating, one send per WHAT; runbook H.1): stage the reviewed
# same-boot handoff tool (scripts/lab/checkpoint_transition_handoff.py) and write
# its root 0600 config from the current protected bytes. Changes no service.
# Prepend:
#   TOOL8=<first 8 hex of the pinned tool SHA-256>  DAY=<YYYYMMDD of this staging>
#   WHAT=dir    creates the root 0700 /opt/agents-cloud-lab/m5-handoff-$TOOL8-$DAY
#   WHAT=seal   (after upload.py placed checkpoint_transition_handoff.py in it), also
#     TOOL_SHA=<full 64 hex pin; starts with TOOL8>
#     HELPER_A=<64 hex installed node-agent>  HELPER_B=<64 hex release B node-agent>
#     REL_T=<8 hex release B commit prefix>  DAY_T=<YYYYMMDD of release B's staging>
#   seal makes the tool root 0400, checks its hash and that it imports under
#   `python3 -I`, refuses a node or helper drop-in, writes target/ (the two units
#   with only the /releases/<HELPER_A>/ path replaced, once each; preflight.json
#   with only the node-agent artifact changed), writes handoff.json (units,
#   target_units, target_preflight, the eight configs, the G3 installer journal
#   (DATA/service-install/complete.json on the lab filesystem), both
#   binaries, boot ID; the ticket is never pinned), runs the tool's read-only
#   --validate-config on it, and prints every pin, handoff_config_sha256 (the
#   CONFIG_SHA of handoff-run.sh) and target_node_unit_sha256 (the NODE_UNIT_SHA
#   of deliver.sh after the handoff).
# Refuses (exit 2, nothing changed) on a malformed value, another host, an
# existing target (dir), an already sealed directory, a drop-in or a wrong binary
# (seal). Exit 3 after sealing began (config writer or validation refused): keep
# the stage for inspection; never resend.
set -u
refuse() { echo "refused: $*"; exit 2; }
H64='^[0-9a-f]{64}$'
[[ ${TOOL8-} =~ ^[0-9a-f]{8}$ ]] || refuse 'TOOL8 must be prepended as 8 lowercase hex digits'
[[ ${DAY-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY must be prepended as YYYYMMDD'
case "${WHAT-}" in
  dir)
    for k in TOOL_SHA HELPER_A HELPER_B REL_T DAY_T; do
      eval "[ -z \"\${$k+x}\" ]" || refuse "$k applies only to WHAT=seal"
    done ;;
  seal)
    [[ ${TOOL_SHA-} =~ $H64 ]] || refuse 'TOOL_SHA must be prepended as 64 lowercase hex digits'
    [ "${TOOL_SHA:0:8}" = "$TOOL8" ] || refuse 'TOOL_SHA must start with TOOL8'
    [[ ${HELPER_A-} =~ $H64 ]] || refuse 'HELPER_A must be prepended as 64 lowercase hex digits'
    [[ ${HELPER_B-} =~ $H64 ]] || refuse 'HELPER_B must be prepended as 64 lowercase hex digits'
    [ "$HELPER_A" != "$HELPER_B" ] || refuse 'HELPER_B must differ from HELPER_A'
    [[ ${REL_T-} =~ ^[0-9a-f]{8}$ ]] || refuse 'REL_T must be prepended as 8 lowercase hex digits'
    [[ ${DAY_T-} =~ ^20[0-9]{6}$ ]] || refuse 'DAY_T must be prepended as YYYYMMDD' ;;
  *) refuse 'WHAT must be prepended as dir or seal' ;;
esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-handoff-$TOOL8-$DAY
T=$S/checkpoint_transition_handoff.py
umask 077
if [ "$WHAT" = dir ]; then
  { [ -e "$S" ] || [ -L "$S" ]; } && refuse "$S already exists"
  mkdir -m 0700 "$S" || refuse "cannot create $S"
  stat -c '%U:%G %a %n' "$S"
  echo handoff_stage_dir_created
  exit 0
fi
[ -d "$S" ] && [ ! -L "$S" ] && [ "$(stat -c '%u:%a' "$S")" = 0:700 ] || refuse "$S is not the root 0700 handoff directory"
for p in target runs handoff.json; do
  { [ -e "$S/$p" ] || [ -L "$S/$p" ]; } && refuse "$S is already sealed ($p exists)"
done
shopt -s dotglob nullglob
for f in "$S"/*; do
  [ "${f##*/}" = checkpoint_transition_handoff.py ] || refuse "unexpected file ${f##*/}"
done
shopt -u dotglob nullglob
[ -f "$T" ] && [ ! -L "$T" ] && [ "$(stat -c %h "$T")" = 1 ] || refuse 'checkpoint_transition_handoff.py is missing or not a single-link regular file'
echo "$TOOL_SHA  $T" | sha256sum -c --strict - >/dev/null 2>&1 || refuse 'handoff tool hash differs from TOOL_SHA'
for u in agents-cloud-node.service agents-cloud-helper.service; do
  [ -z "$(systemctl show -p DropInPaths --value "$u")" ] || refuse "$u has a drop-in"
  for d in /etc/systemd/system /run/systemd/system /usr/lib/systemd/system /lib/systemd/system; do
    { [ -e "$d/$u.d" ] || [ -L "$d/$u.d" ]; } && refuse "$d/$u.d exists"
  done
done
SRC=/opt/agents-cloud-services/releases/$HELPER_A/node-agent
TGT=/opt/agents-cloud-lab/release-m3-$REL_T-$DAY_T/extracted/bin/node-agent
[ -f "$SRC" ] && [ "$(sha256sum < "$SRC" | cut -c1-64)" = "$HELPER_A" ] || refuse "installed node-agent is not HELPER_A"
[ -f "$TGT" ] && [ ! -L "$TGT" ] && [ "$(sha256sum < "$TGT" | cut -c1-64)" = "$HELPER_B" ] || refuse "release B node-agent is not HELPER_B"
{ [ -e "/opt/agents-cloud-services/releases/$HELPER_B" ] || [ -L "/opt/agents-cloud-services/releases/$HELPER_B" ]; } && refuse 'target release directory already exists'
set -e
chown root:root "$T"
chmod 0400 "$T"
echo "$TOOL_SHA  $T" | sha256sum -c --strict -
python3 -I -B "$T" --help > /dev/null
echo handoff_tool_imports_isolated
mkdir -m 0700 "$S/target" "$S/runs"
set +e
python3 -I -B -c '
import hashlib, json, os, stat, sys
S, A, B, SRC, TGT = sys.argv[1:6]
E = "/etc/agents-cloud-services/"
# The G3 installer journal: the installer data_dir is the lab filesystem mounted at
# m5_lab02_install.py DATA (the M3 journal directory does not exist on M5).
J = "/var/lib/agents-cloud/m5-desktop-runtime/service-install/complete.json"
UNITS = ("agents-cloud-node.service", "agents-cloud-helper.service")
RELEASE = "/opt/agents-cloud-services/releases/%s/node-agent" % B
def sha(raw): return hashlib.sha256(raw).hexdigest()
def pin(path): return {"path": path, "sha256": sha(open(path, "rb").read())}
def create(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    return pin(path)
def fail(message): print("refused: " + message); sys.exit(3)
units, targets = {}, {}
for u in UNITS:
    path = "/etc/systemd/system/" + u
    raw = open(path, "rb").read()
    if raw.count(SRC.encode()) != 1: fail(u + " does not name the installed node-agent exactly once")
    units[u] = pin(path)
    targets[u] = create(S + "/target/" + u, raw.replace(SRC.encode(), RELEASE.encode()), stat.S_IMODE(os.stat(path).st_mode))
raw = open(E + "preflight.json", "rb").read()
old_path, old_sha = json.dumps(SRC).encode(), json.dumps(A).encode()
if raw.count(old_path) != 1: fail("preflight.json does not name the installed node-agent path exactly once")
changed = raw.replace(old_path, json.dumps(RELEASE).encode())
if changed.count(old_sha) != 1: fail("preflight.json does not name HELPER_A exactly once")
changed = changed.replace(old_sha, json.dumps(B).encode())
expected = json.loads(raw)
nodes = [a for a in expected.get("artifacts", []) if a.get("kind") == "node-agent"]
if len(nodes) != 1 or nodes[0].get("path") != SRC or nodes[0].get("sha256") != A: fail("preflight node-agent artifact is not the installed one")
nodes[0].update(path=RELEASE, sha256=B)
if json.loads(changed) != expected: fail("preflight rewrite changed more than the node-agent artifact")
target_preflight = create(S + "/target/preflight.json", changed, 0o600)
names = ("helper.json", "node.json", "preflight.json", "smoke-profile.json", "runtime-trust.json", "network.json", "server-ca.pem", "node-ca.pem")
for n in names:
    if not os.path.isfile(E + n): fail("missing installed config " + n)
if not os.path.isfile(J) or os.path.islink(J): fail("missing G3 installer journal " + J)
config = {"version": 1, "scope": "isolated_m5_same_boot_binary_handoff",
          "boot_id": open("/proc/sys/kernel/random/boot_id").read().strip(),
          "installed_binary": {"path": SRC, "sha256": A}, "target_binary": {"path": TGT, "sha256": B},
          "units": units, "target_units": targets, "target_preflight": target_preflight,
          "configs": [pin(E + n) for n in names],
          "installer_journal": pin(J),
          "deadline_seconds": 180}
create(S + "/handoff.json", (json.dumps(config, indent=2, sort_keys=True) + "\n").encode(), 0o600)
print("target_node_unit_sha256=" + targets[UNITS[0]]["sha256"])
print("target_helper_unit_sha256=" + targets[UNITS[1]]["sha256"])
' "$S" "$HELPER_A" "$HELPER_B" "$SRC" "$TGT"
rc=$?
[ "$rc" = 0 ] || { echo "stage_incomplete: config writer exit $rc; keep the stage for inspection"; exit 3; }
echo '== handoff.json'
cat "$S/handoff.json"
echo '== validate-config'
python3 -I -B "$T" --validate-config --config "$S/handoff.json"
rc=$?
echo "validate_exit=$rc"
[ "$rc" = 0 ] || { echo 'stage_incomplete: staged config failed validation; keep the stage for inspection'; exit 3; }
stat -c '%U:%G %a %s %n' "$S" "$T" "$S/handoff.json" "$S/target" "$S"/target/* "$S/runs"
echo "handoff_config_sha256=$(sha256sum < "$S/handoff.json" | cut -c1-64)"
echo handoff_stage_sealed
