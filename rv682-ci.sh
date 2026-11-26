#!/bin/sh
# rv682 review runner (not for commit)
set -e
export PATH=$PATH:/usr/local/go/bin
echo "== gofmt"; gofmt -l internal/cprecovery cmd/control-plane-recovery internal/releasebuild || true
echo "== pg client"
(apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y postgresql-common >/dev/null && /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y postgresql-client-16 >/dev/null) || { echo PGCLIENT-FAIL; exit 9; }
export AGENTS_CLOUD_TEST_POSTGRES_BIN=/usr/lib/postgresql/16/bin
$AGENTS_CLOUD_TEST_POSTGRES_BIN/pg_dump --version
echo "== vet"; go vet ./internal/cprecovery/ ./cmd/control-plane-recovery/ ./internal/releasebuild/
echo "== tests"
go test -count=1 ${RV_PKGS:-./internal/cprecovery/ ./cmd/control-plane-recovery/ ./cmd/control-plane/ ./internal/metrics/... ./internal/releasebuild/ ./internal/hostpath/} ${RV_ARGS:-} 2>&1 | tail -${RV_TAIL:-80}
