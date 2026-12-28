#!/usr/bin/env bash
# Run the compiled integration fixture from its package so Node can load
# testdata. The Go test requires a loopback shapebox_test database.
set -euo pipefail
umask 077
case $# in
  1) ;;
  2) [[ $2 == --gateway && -f ${1%/*}/shapebox && -x ${1%/*}/shapebox ]] ;;
  *) exit 2 ;;
esac
[[ $1 == /* && -f $1 && -x $1 ]]
: "${SHAPEBOX_TEST_DATABASE_URL:?disposable PostgreSQL required}"
[[ -f ${SHAPEBOX_PLAYWRIGHT_MODULE:?locked Playwright module required} ]]
tmp=$(mktemp -d "${TMPDIR:-/tmp}/customer-preview.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd internal/httpapi
SHAPEBOX_CUSTOMER_BROWSER=1 TMPDIR="$tmp" "$1" -test.v -test.timeout=4m \
  -test.run='^TestCustomerPreviewBrowser$' | tee "$tmp/result"
for suffix in '' /fresh /replay; do
  grep -Eq "^[[:space:]]*--- PASS: TestCustomerPreviewBrowser$suffix [(]" "$tmp/result" || {
    echo "Missing customer preview browser pass for TestCustomerPreviewBrowser$suffix" >&2
    exit 1
  }
done

# Reuse the binary and loopback database. Each replay creates a fresh schema.
SHAPEBOX_OPERATION_BROWSER=1 TMPDIR="$tmp" "$1" -test.v -test.timeout=4m \
  -test.run='^TestOperationSSE(NativeBrowser|Dashboard)Replay$' | tee "$tmp/operations"
for name in TestOperationSSENativeBrowserReplay TestOperationSSEDashboardReplay; do
  grep -Eq "^[[:space:]]*--- PASS: $name [(]" "$tmp/operations" || {
    echo "Missing operation browser pass for $name" >&2
    exit 1
  }
done

# The default preview job builds only the HTTP test binary. The optional
# membership fixture also runs the adjacent CLI to revoke and restore access.
if [[ $# == 1 ]]; then exit 0; fi

# A1 native WSS refusals use the same local-only PostgreSQL guard and binary.
SHAPEBOX_A1_BROWSER=1 TMPDIR="$tmp" "$1" -test.v -test.timeout=3m \
  -test.run='^TestA1GatewayBrowser$' | tee "$tmp/a1"
grep -Eq '^--- PASS: TestA1GatewayBrowser [(]' "$tmp/a1" || {
  echo "Missing native A1 gateway browser pass" >&2
  exit 1
}

# No dashboard polling or terminal read traffic during these idle checks.
SHAPEBOX_A2_BROWSER=1 TMPDIR="$tmp" "$1" -test.v -test.timeout=3m \
  -test.run='^TestA2GatewayBrowser$' | tee "$tmp/a2"
for suffix in '' /terminal /desktop; do
  grep -Eq "^[[:space:]]*--- PASS: TestA2GatewayBrowser$suffix [(]" "$tmp/a2" || {
    echo "Missing native idle A2 browser pass for TestA2GatewayBrowser$suffix" >&2
    exit 1
  }
done
test "$(grep -c 'CLI removal and restoration receipts verified, idle 4401 unauthorized, ticket 403' "$tmp/a2")" -eq 2
