#!/usr/bin/env bash
# Run both complete packages. A root-only subtest can skip under a passing parent.
set -euo pipefail
results=$(mktemp)
trap 'rm -f "$results"' EXIT
go test -count=1 -timeout 45m -v ./internal/serviceinstall ./internal/nodeteardown 2>&1 | tee "$results"

require_pass() {
  local name
  for name in "$@"; do
    if ! grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$results"; then
      echo "Missing pass for $name" >&2
      exit 1
    fi
  done
}

require_pass TestServiceInstallSharedUnitDirectory TestApplyUnitDirectoryLock \
  TestUpgradeServiceRoots TestRollbackRootMatches TestRollbackConfigLock
require_pass TestUpgradeServiceRoots/{stable,unlocked_DATA,different_DATA_open,shared_DATA,busy_units,busy_config} \
  TestUpgradeServiceRoots/{replace_units,replace_config,drop_DATA_lock,first_journal,later_publication,config_changed,reacquired_DATA}
require_pass TestRollbackRootMatches/{private,system,nil,closed,wrong_name,unclean,relative,file,missing,replacement} \
  TestRollbackRootMatches/{symlink,ancestor_symlink,ancestor_replacement,owner,group,writable,ancestor_owner,ancestor_writable}
require_pass TestRollbackConfigLock/{config,units}/{stable,competing,unlock,downgrade,replacement,content_change,closed_pin,wrong_mode}
require_pass TestRollbackUnits TestRollbackGroups TestUpgradeBackupFormsLocked TestUpgradeFormReplacement
require_pass TestRollbackUnits/{forward_helper,disabled_without_forwarding} TestRollbackGroups/{wrong_helper_uid,wrong_helper_gid}
require_pass TestUpgradeBackupFormsLocked/{rollback_files_final_displaced_group,rollback_files_final_group_read_error}
require_pass TestUpgradeBackupFormsLocked/rollback_files_after_confirmation_{transition,displaced_group,lock_lost,cancel,group_read_error}
