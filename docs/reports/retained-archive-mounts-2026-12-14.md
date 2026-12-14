# Retained teardown archive mounts, 14 December 2026

Three offline checks failed before `a8862a6e9`. The journal reader
accepted the same DATA device and inode under a different mount ID. The
locked archive review accepted a payload whose mount ID changed or became
unavailable after the last mount inventory. Both witness challenges
succeeded in each archive case.

The [journal reader](../../internal/nodeteardown/retained_journal_linux.go)
now compares the DATA descriptor's mount ID to the original host record
before walking the tree. The enclosing review already checked that binding
around each challenge. The [archive walk](../../internal/nodeteardown/retained_archives_linux.go)
now checks each destination's own mount ID against its archive root on
every pass. It uses no-follow metadata queries and leaves archived
payloads unopened. The full mount inventory remains necessary for mounts
below opaque directories.

## Evidence

The [journal fixture](../../internal/nodeteardown/retained_journal_linux_test.go)
and [locked review](../../internal/nodeteardown/retained_review_linux_test.go)
used temporary installation files, completed teardown journals, real
Linux filesystem calls and disposable keys. Tests translated actual
`statx` results to fixture mount IDs and injected the change or read error.
The locked review held a real exclusive DATA lock. No mount was created.
These point-in-time checks still depend on continuous external custody.

Go 1.27.3 ran 17 tests on Linux ARM64 in a disposable Alpine 3 container
with networking disabled and seven portable tests on macOS ARM64 under
the race detector. Each suite passed three times without skips, including
the mixed-history refresh. Native and Linux AMD64 vet passed. The separate
[publication interruption test](../../internal/nodeteardown/retained_publication_integration_test.go)
passed three times under the race detector against disposable PostgreSQL
16.16. It covered a busy row, pending publication, rollback, lost
acknowledgement and an append during the final observation.

```sh
tests='^Test(Retained|InventoryCheckpoint|MixedHistory)'
go test -p 1 -race -v -count=3 -run "$tests" ./internal/nodeteardown
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o teardown.test ./internal/nodeteardown
# In Linux, from internal/nodeteardown with sibling hostruntime/testdata
../../teardown.test -test.v -test.run "$tests" -test.count=3
# From the project root with SHAPEBOX_TEST_DATABASE_URL set to a disposable database
go test -p 1 -race -tags integration -count=3 -run '^TestRetainedPublicationInterruption$' ./internal/nodeteardown
```

The publication test used a scratch table. No installed archive, witness
service or host was changed. A second installation's teardown remains
blocked by the original journals and anchors.
