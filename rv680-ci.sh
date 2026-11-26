#!/bin/sh
chmod 755 /tmp && mkdir -m 700 /tmp/w && export TMPDIR=/tmp/w GOCACHE=/tmp/gocache
[ -s /etc/machine-id ] || echo 5f3e0c9a2b7d4e81a6c0f1d2e3b4a596 > /etc/machine-id
cd /src
echo "== gofmt"; gofmt -l internal/hostruntime internal/hostpath migrations
echo "== vet"; go vet ./internal/hostruntime ./internal/hostpath || echo VET_FAIL
echo "== hostruntime"
go test ./internal/hostruntime -run '^(TestRebootInventory.*|TestCheckpointStoreOwnerLockGuardRejectsBypasses|TestFixturePIDGuardScan|TestOwnerLockGuardRejectsUnfencedPrimitives|TestHostileGuestSpoofGuardIndependentlyRefuses)$' -count=1 -timeout 60m -v > /tmp/w/hr.log 2>&1; echo "hostruntime rc=$?"
grep -cE '^\s*--- PASS' /tmp/w/hr.log; grep -E '^\s*--- (FAIL|SKIP)|^(ok|FAIL|panic)' /tmp/w/hr.log | head -40
grep -E '^--- (PASS|FAIL): TestRebootInventory(AcceptsGuestExec|RefusesTamperedGuestExec|AcceptsDeadOwner|RefusesTamperedDeadOwner|FamilyAudit|RefusesUnadapted)' /tmp/w/hr.log
echo "== hostpath guard"; go test ./internal/hostpath -run 'TestHostPathInventoryGuard|TestHostPathGuardFlagsFixture' -count=1 -v 2>&1 | grep -E '^(--- |ok|FAIL)'
echo "== migrations PG"; go test ./migrations -run 'TestRebootFenceCompleteness|TestExecRetirementUpgrade|TestCheckpointResumeRetirementRefusal' -count=1 -v -timeout 30m 2>&1 | grep -E '^(--- |ok|FAIL|panic)|SKIP'
echo "== mutants"; sh /src/rv680-mutants.sh
