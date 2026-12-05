#!/bin/sh
# Writes the published, transition-cleaned REV_S5 store that
# TestR4DrainsPassOnPublishedREVS5Store (internal/m3teardown) reads.
#
#   write-store.sh <REV_S5 tree> <output dir> <writer gid>
#
# <REV_S5 tree> is `git archive 209328d6` (REV_S5, lab02's helper) unpacked
# OUTSIDE this module (an old-revision tree inside it fails the CKP-16
# source guards). Root only, in a disposable container. The writer runs
# REV_S5's own K.1 -> K.2 -> K.3 code under egid <writer gid> (61002 is the
# helper unit's Group=, lab02's shape).
set -eu
tree=$1 out=$2 gid=$3
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "root required" >&2; exit 2; }
[ -f "$tree/internal/hostruntime/checkpoint_transition_drain.go" ] || { echo "not a REV_S5 tree: $tree" >&2; exit 2; }
cp "$here/revs5_writer_linux_test.go.txt" "$tree/internal/hostruntime/revs5_writer_linux_test.go"
bin=$(mktemp -d)/revs5-writer.test
(cd "$tree" && go test -c -o "$bin" ./internal/hostruntime/)
mkdir -m 0700 -p "$out"
REVS5_STORE_OUT=$out REVS5_WRITER_GID=$gid "$bin" -test.run '^TestRevS5PublishedStoreWriter$' -test.v -test.count=1 -test.timeout 20m
[ -s "$out/revs5-own-verifiers.txt" ] || { echo "the writer did not finish" >&2; exit 1; }
