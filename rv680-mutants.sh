#!/bin/sh
# rv680 review mutants. Runs inside the lab container from /src.
cd /src/internal/hostruntime || exit 2
RUN='TestRebootInventory(AcceptsGuestExecRetention|RefusesTamperedGuestExecRetention|AcceptsDeadOwnerRecovery|RefusesTamperedDeadOwnerRecovery|FamilyAudit|RefusesUnadaptedFamilies)'
EXRET=reboot_inventory_exec_retirement_linux.go
REC=reboot_inventory_persistent_recovery_linux.go
EXEC=reboot_inventory_exec_linux.go
WALK=reboot_inventory_linux.go
killed=0; survived=0; notapplied=0
m() { # name file perl-substitution
  name=$1 file=$2 expr=$3
  cp "$file" "/tmp/w/mut.bak"
  perl -0pi -e "$expr" "$file"
  if cmp -s "$file" /tmp/w/mut.bak; then echo "MUTANT $name NOT_APPLIED"; notapplied=$((notapplied+1)); return; fi
  if go test . -run "$RUN" -count=1 -timeout 20m >/tmp/w/mut.log 2>&1; then
    echo "MUTANT $name SURVIVED"; survived=$((survived+1)); tail -3 /tmp/w/mut.log
  else
    echo "MUTANT $name KILLED ($(grep -m1 -E -- '--- FAIL|build failed|cannot|undefined' /tmp/w/mut.log | head -c 160))"; killed=$((killed+1))
  fi
  cp /tmp/w/mut.bak "$file"
}
newfile() { # name content
  name=$1
  printf '%s\n' "$2" > rv680_probe.go
  if go test . -run 'TestRebootInventoryFamilyAudit' -count=1 >/tmp/w/mut.log 2>&1; then
    echo "MUTANT $name SURVIVED"; survived=$((survived+1))
  else
    echo "MUTANT $name KILLED ($(grep -m1 -E 'not in the family audit|FAIL|undefined' /tmp/w/mut.log | head -c 160))"; killed=$((killed+1))
  fi
  rm -f rv680_probe.go
}
m M01-exret-no-receipt-check $EXRET 's/if value\.Receipt == nil \{/if false \&\& value.Receipt == nil {/'
m M02-exret-no-generation    $EXRET 's/ \|\| c\.NodeGenerationSHA256 != q\.OldGeneration\.hash\(\)//'
m M03-exret-no-node          $EXRET 's/ \|\| c\.NodeID != q\.NodeID//'
m M04-exret-no-owner         $EXRET 's/c\.OwnerOperationID != owner\.OwnerOperationID \|\| //'
m M05-exret-no-retired-scan  $EXRET 's/range \[\]string\{"intent", "result", "expired", "terminal"\}/range []string{}/'
m M06-exret-no-dir-mode      $EXRET 's/directory\.Mode != 0700/directory.Mode == 01/'
m M07-exret-no-valid         $EXRET 's/ \|\| !value\.valid\(\)//'
m M08-exret-empty-accepted   $EXRET 's/return &RecoveryInventoryRefusal\{Reason: RecoveryRefusalUnfinishedExecRetirement, Path: base\}/return nil/'
m M09-exret-pending-ignored  $EXRET 's/if name == base\+"\/state\.pending\.json" \{/if name == base+"\/state.pending.json" { continue/'
m M10-rec-no-stop-required   $REC   's/if !hasStop \{/if false {/'
m M11-rec-no-receipt-valid   $REC   's/ \|\| !validRecoveryReceipt\(receipt, intent, started\)//'
m M12-rec-no-intent-exact    $REC   's/ \|\| intent != want//'
m M13-rec-no-stopped-equal   $REC   's/if !reflect\.DeepEqual\(stopped, receipt\.Status\) \{/if false \&\& !reflect.DeepEqual(stopped, receipt.Status) {/'
m M14-rec-unknown-name       $REC   's/if !operationPattern\.MatchString\(id\) \{/if false {/'
m M15-rec-no-route-binding   $REC   's/!routed \|\| route\.Owner != owner\.OwnerOperationID \|\| //'
m M16-rec-no-dir-mode        $REC   's/directory\.Mode != 0700/directory.Mode == 01/'
m M17-rec-no-receipt-unfinished $REC 's/if !hasReceipt \{/if false {/'
m M18-exec-no-terminal-hash  $EXEC  's/ \|\| hash != terminal\.ResultSHA256//'
m M19-exec-no-window-floor   $EXEC  's/in\.RequestWindowUnix >= guestExecWindowFloor/in.RequestWindowUnix >= 0/'
m M20-exec-any-retirement-version $EXEC 's/r\.RetirementVersion != retirementVersion/r.RetirementVersion > 1/'
m M21-exec-terminal-alone    $EXEC  's/\} else if _, expired := results\["expired"\]; !expired \{/} else if false {/'
m M22-exec-terminal-v1       $EXEC  's/if in\.Version != 2 \|\| !execTerminalMatches/if !execTerminalMatches/'
m M23-walk-no-owner-typed    $WALK  's/if reason, ok := inventoryRefusedOwnerFamilies\[parts\[2\]\]; ok \{/if reason, ok := inventoryRefusedOwnerFamilies[parts[2]]; ok \&\& false {/'
m M24-walk-no-root-typed     $WALK  's/if reason, ok := inventoryRefusedRootContexts\[parts\[0\]\]; ok \{/if reason, ok := inventoryRefusedRootContexts[parts[0]]; ok \&\& false {/'
newfile M25-new-literal-writer 'package hostruntime
import "path/filepath"
func rv680Probe(workspace string) string { return filepath.Join(workspace, "rv680-new-family") }'
newfile M26-new-constant-writer 'package hostruntime
import "path/filepath"
const rv680ProbeFamily = "rv680-const-family"
func rv680Probe(workspace string) string { return filepath.Join(workspace, rv680ProbeFamily) }'
echo "MUTANTS killed=$killed survived=$survived not_applied=$notapplied"
