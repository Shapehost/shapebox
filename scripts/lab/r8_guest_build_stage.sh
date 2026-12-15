#!/bin/bash
# Finish the existing R8 private-mount worker with the original builder exit.
# Pass the saved status only. Never invoke a builder, mount or network client.
set -u
[[ $# == 1 && $1 =~ ^(0|[1-9][0-9]{0,2})$ && $1 -le 255 ]] || exit 2
status=$1
script=${BASH_SOURCE[0]%/*}/r8_guest_build_stage.py
# Missing tools, diagnostics or a closed output pipe cannot replace the
# original exit code. Missing output means there is no stage evidence.
python3 -IB "$script" "$status" 2>/dev/null || :
exit "$status"
