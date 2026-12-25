#!/usr/bin/env bash
# Run only in the Linux unit container. Drop privileges before opening any review.
set -euo pipefail
test "$(id -u)" = 0
umask 077
dir=$(mktemp -d /tmp/operator.XXXXXXXX)
trap 'rm -rf -- "$dir"' EXIT
go build -o "$dir/shapebox" ./cmd/shapebox
go test -c -o "$dir/machines.test" ./internal/machines
chmod 0755 "$dir/shapebox" "$dir/machines.test"
chmod 0711 "$dir"
cd /tmp
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
    env -i HOME=/tmp TMPDIR=/tmp "$dir/machines.test" -test.v -test.timeout=30s \
    -test.run='^TestCustomerOperatorConfig(Refusals|Drift)?$' | tee "$dir/config"
env -i HOME=/tmp TMPDIR=/tmp SHAPEBOX_TEST_OPERATOR_CLI="$dir/shapebox" \
    "$dir/machines.test" -test.v -test.timeout=60s \
    -test.run='^TestCustomerPreviewOperatorService$' | tee "$dir/service"
if grep -F -- '--- SKIP:' "$dir/config" "$dir/service"; then exit 1; fi
for name in TestCustomerOperatorConfig{,Refusals,Drift} TestCustomerOperatorConfigRefusals/same_peer \
    TestCustomerOperatorConfigDrift/{review,assignment,seed}_ancestor; do
    grep -Fq -- "--- PASS: $name (" "$dir/config"
done
test "$(grep -c -- '--- PASS: TestCustomerOperatorConfig' "$dir/config")" = 38
for name in TestCustomerPreviewOperatorService{,/valid,/floor,/peer,/assignment,/key,/custody,/same_uid,/socket_group,/missing_eof,/withdrawal}; do
    grep -Fq -- "--- PASS: $name (" "$dir/service"
done
