# lab02 QGA payload (one send per WHAT; runbook M-C, or M in W6): stage the pinned
# teardown tool revision r4 (lab-m5-teardown, gap G10) for the M5
# installed-transition installation. Prepend:
#   WHAT=dirs     create root 0700 .../m5-teardown-20261204 and its teardown-r4/;
#                 refuses an existing stage
#   WHAT=replace  restage an unused stage (a plan that refused wrote no
#                 manifest): the stage holds only teardown-r4/ with at most a
#                 superseded r4 binary (SUPERSEDED_SHA) and at most a staged
#                 vmctl that is the current pin (kept) or a superseded one
#                 (SUPERSEDED_VMCTL_SHA), and state/ with at most the plan's
#                 empty lock; removes the superseded binaries and nothing
#                 else, after every check. Then upload.py and WHAT=binary
#                 (and WHAT=vmctl), as after WHAT=dirs. Refuses anything else:
#                 a manifest, step, dump or receipt (a used stage is never
#                 restaged), a decision record, any other file, or a staged
#                 binary or vmctl that is not a superseded pin
#   WHAT=binary   after upload.py: make teardown-r4/lab-m5-teardown root 0500
#                 single-link and check its pin in this same call
#   WHAT=vmctl    after upload.py: make teardown-r4/vmctl (the step-03 vmctl
#                 built from r4's merge; runbook "W6 resume after the M.3
#                 drain refusal") root 0500 single-link and check its pin
#                 VMCTL_SHA in this same call
#   WHAT=decision (only with REVOCATION=not-reached, M5-H7 = not-revoked): after
#                 upload.py placed revocation-decision.json in the stage, make it
#                 root 0600 single-link
# This text never names an installation path, the lab filesystem or the
# forwarding account, so the tool's process guard cannot see it.
set -u
refuse() { echo "refused: $*"; exit 2; }
case "${WHAT-}" in dirs|replace|binary|vmctl|decision) ;; *) refuse 'WHAT must be prepended as dirs, replace, binary, vmctl or decision' ;; esac
[ "$(id -u)" = 0 ] || refuse 'run as root'
[ "$(cat /etc/hostname 2>/dev/null)" = agents-cloud-m0-02 ] || refuse 'not lab02 (hostname)'
[ "$(tr A-Z a-z < /sys/class/dmi/id/product_uuid 2>/dev/null)" = cb9d447f-5fc1-4e42-9358-4db0d7925d83 ] || refuse 'not lab02 (SMBIOS UUID)'
S=/opt/agents-cloud-lab/m5-teardown-20261204
B=$S/teardown-r4/lab-m5-teardown
V=$S/teardown-r4/vmctl
# The SHA-256 of lab-m5-teardown built twice from r4's merge commit (runbook M.1).
TEARDOWN_SHA='ba8a55d6c37aeb4087bcd712646df9ad6780d42171be5030d4f9cc21a2ee9b63'
# The SHA-256 of vmctl built twice from the same merge (runbook M.1): r4's
# step 03 runs it instead of the installed release A5 vmctl.
VMCTL_SHA='512132de0e84293a2f883108604619e0666d46202c25e8c20fed8467af43065c'
# The step-03 vmctl binaries an earlier reviewed pin staged, or pinned for
# staging, that an unused stage may hold: none (no vmctl was ever staged).
SUPERSEDED_VMCTL_SHA=''
# The r4 binaries an earlier reviewed pin staged, or pinned for staging, that
# an unused stage may hold: 3b1c5a40… (#788's merge 522e1e30, left by the
# refused 28 November M-C r2 attempt), 853f12d1… (#810's merge 6af00a44,
# the first post-reset route, pinned by #812; its window never sent) and
# bc5c119c… (#814's merge c2bafee3, the accepted-boot route, pinned by #815;
# MC-R.3 staged it on 29 November and its plan refused at MC-R.4), and
# 2d7f3050… (#816's merge 5f53623f, the accept-loss route, pinned by #818;
# MC-R r3's MC-R.3 staged it on 30 November and its plan refused at sshd -t),
# and dd5c5150… (#875's merge 81e50b69, M-D's w5ppp-i5 binary, pinned by
# #878; M-D.3 staged it on 1 December and its plan refused at argument
# parsing at M-D.4; M-D.3′'s WHAT=replace removes it), and 5146d79a…
# (#927's merge 56c0699c, pinned by #933; W6's M.2 staged it on the W2⁗
# stage m5-teardown-20261204 on 4 December and its plan refused at M.3; the
# resumed M.2's WHAT=replace removes it). 98b519cc… (#921's merge cb9dcfa7,
# pinned by #926) was never staged, so it is not added.
SUPERSEDED_SHA='3b1c5a40354f98a36adcb3a9792b025bc582c5b9a481c88e210407ee8cf7a34d 853f12d1bf03726d5749544470a50339f97a5c2652e739645f6676caeaeadc40 bc5c119c3d3404d4f966fd8e6ce4245bc8557794a67a480e800dd807167d4114 2d7f3050ff0e51a17be7fe423609536069b391e35f10b9a74ea873f2403c423f dd5c5150bdc27c2e4c75a1fd621037d8a83f5389288b91ac7a02f5c2539bd3bd 5146d79a9a9515096822c92d07ae1304c3b3f8e9ed3d4798f6b8f0084957ff5f'
set -e
umask 077
case "$WHAT" in
dirs)
  [ -e "$S" ] || [ -L "$S" ] && refuse "$S already exists (a stage whose plan refused: WHAT=replace)"
  mkdir -m 0700 "$S" "$S/teardown-r4"
  stat -c '%U:%G %a %n' "$S" "$S/teardown-r4"
  ;;
replace)
  [[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
  [[ $VMCTL_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'staged vmctl pin is not filled in (pins PR after the r4 merge)'
  root_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u %a' "$1")" = '0 700' ]; }
  root_dir "$S" || refuse "$S is not the root 0700 stage (send WHAT=dirs for a new one)"
  root_dir "$S/teardown-r4" || refuse 'teardown-r4 is not the root 0700 binary directory'
  shopt -s nullglob dotglob
  for p in "$S"/*; do
    case "${p##*/}" in teardown-r4|state) ;; *) refuse "the stage holds ${p##*/}: not an unused stage" ;; esac
  done
  if [ -e "$S/state" ] || [ -L "$S/state" ]; then
    root_dir "$S/state" || refuse 'state is not the root 0700 state directory'
    for p in "$S/state"/*; do
      [ "${p##*/}" = lock ] || refuse "state holds ${p##*/}: a plan or apply recorded it; a used stage is never restaged"
    done
    if [ -e "$S/state/lock" ] || [ -L "$S/state/lock" ]; then
      [ -f "$S/state/lock" ] && [ ! -L "$S/state/lock" ] && [ "$(stat -c '%u %a %h %s' "$S/state/lock")" = '0 600 1 0' ] || refuse 'state/lock is not the empty root 0600 lock'
    fi
  fi
  for p in "$S/teardown-r4"/*; do
    case "${p##*/}" in lab-m5-teardown|vmctl) ;; *) refuse "teardown-r4 holds ${p##*/}" ;; esac
  done
  # Every check first; nothing is removed until both files passed.
  rm_b='' rm_v=''
  if [ -e "$B" ] || [ -L "$B" ]; then
    [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
    got=$(sha256sum "$B")
    got=${got%% *}
    [ "$got" = "$TEARDOWN_SHA" ] && refuse 'the stage already holds the pinned binary: send WHAT=binary'
    case " $SUPERSEDED_SHA " in *" $got "*) ;; *) refuse "the staged binary $got is not a superseded r4 pin" ;; esac
    rm_b=$got
  fi
  if [ -e "$V" ] || [ -L "$V" ]; then
    [ -f "$V" ] && [ ! -L "$V" ] && [ "$(stat -c %h "$V")" = 1 ] || refuse 'staged vmctl is not a single-link regular file'
    got=$(sha256sum "$V")
    got=${got%% *}
    if [ "$got" = "$VMCTL_SHA" ]; then
      echo "kept pinned vmctl $got"
    else
      case " $SUPERSEDED_VMCTL_SHA " in *" $got "*) ;; *) refuse "the staged vmctl $got is not a superseded vmctl pin" ;; esac
      rm_v=$got
    fi
  fi
  if [ -n "$rm_b" ]; then
    rm -f -- "$B"
    echo "removed superseded $rm_b"
  fi
  if [ -n "$rm_v" ]; then
    rm -f -- "$V"
    echo "removed superseded vmctl $rm_v"
  fi
  stat -c '%U:%G %a %n' "$S" "$S/teardown-r4"
  ;;
binary)
  [[ $TEARDOWN_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'teardown binary pin is not filled in (pins PR after the r4 merge)'
  [ -d "$S/teardown-r4" ] && [ ! -L "$S/teardown-r4" ] && [ "$(stat -c '%u %a' "$S/teardown-r4")" = '0 700' ] || refuse 'teardown-r4 is not the root 0700 binary directory (send WHAT=dirs first)'
  [ -f "$B" ] && [ ! -L "$B" ] && [ "$(stat -c %h "$B")" = 1 ] || refuse 'binary is not a single-link regular file'
  shopt -s nullglob dotglob
  for p in "$S/teardown-r4"/*; do
    case "${p##*/}" in lab-m5-teardown|vmctl) ;; *) refuse "teardown-r4 holds ${p##*/}" ;; esac
  done
  chown root:root "$B"
  chmod 0500 "$B"
  echo "$TEARDOWN_SHA  $B" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$B"
  ;;
vmctl)
  [[ $VMCTL_SHA =~ ^[0-9a-f]{64}$ ]] || refuse 'staged vmctl pin is not filled in (pins PR after the r4 merge)'
  [ -d "$S/teardown-r4" ] && [ ! -L "$S/teardown-r4" ] && [ "$(stat -c '%u %a' "$S/teardown-r4")" = '0 700' ] || refuse 'teardown-r4 is not the root 0700 binary directory (send WHAT=dirs first)'
  [ -f "$V" ] && [ ! -L "$V" ] && [ "$(stat -c %h "$V")" = 1 ] || refuse 'staged vmctl is not a single-link regular file'
  shopt -s nullglob dotglob
  for p in "$S/teardown-r4"/*; do
    case "${p##*/}" in lab-m5-teardown|vmctl) ;; *) refuse "teardown-r4 holds ${p##*/}" ;; esac
  done
  chown root:root "$V"
  chmod 0500 "$V"
  echo "$VMCTL_SHA  $V" | sha256sum -c --strict -
  stat -c '%U:%G %a %h %s %n' "$V"
  ;;
decision)
  D=$S/revocation-decision.json
  [ -f "$D" ] && [ ! -L "$D" ] && [ "$(stat -c %h "$D")" = 1 ] && [ "$(stat -c %s "$D")" -le 4096 ] || refuse 'revocation-decision.json is not a single-link regular file of at most 4096 bytes'
  chown root:root "$D"
  chmod 0600 "$D"
  sha256sum "$D"
  ;;
esac
echo "teardown_r4_stage_${WHAT}_done"
