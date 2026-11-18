#!/bin/bash
# usage: vm.sh <role> <user-action> [args...]  — read-only/ordinary vmctl user commands against the lab02 origin
I=~/.local/share/agents-cloud-tools/m3-lab02-install-20261118/private
V=~/.local/share/agents-cloud-tools/m3-release-f0544afa-20261117/tools/vmctl-darwin
role=$1; action=$2; shift 2
exec "$V" user "$action" --origin https://127.0.0.1:18443 --ca-file "$I/server-ca.pem" --state-dir "$I/state-$role" "$@"
