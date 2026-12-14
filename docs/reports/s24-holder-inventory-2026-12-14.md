# Publication holder inventory, 14 December 2026

Before this change an administrator could see that a 500-row list was
truncated but could not retrieve the rest for one node. The
[store](../../internal/machines/publication_credential_holders.go),
[HTTP handler](../../internal/httpapi/publication_holders.go) and
[CLI](../../cmd/shapebox/user_publication_holder.go) now support
[continuation](../operator/publications.md#reading-all-holder-records).
Responses contain the existing holder metadata and an optional cursor.
No provider credentials are needed to enumerate the records.

The cursor contains the last holder ID and a checksum of the ID, withdrawal
group, node filter and rotation filter. It grants no permissions. The store
rechecks administrator access and reads the anchor and page in one
repeatable-read transaction. The immutable grant timestamp comes from the
anchor. The checksum detects changed filters and a moved anchor. Pages do
not share a snapshot. Restart after holder changes.

## Local verification

At `c18b4cb6c`, 30 top-level executions passed without skips across three
runs on a fresh PostgreSQL 16.16 cluster. The machine fixture read 1,001
rows across tied timestamps and both withdrawal groups. The oldest live
grant had the lowest ID. After 501 rotation marks the remaining 500 rows
had no next cursor. The HTTP fixture returned 500 then one and refused
invalid continuations. The transfer tests include the interrupted stream
case corrected at `7d1a21e65`. A partial payload ending at a chunk
boundary returns `io.ErrUnexpectedEOF`. The test still checks the staged
length, interruption and absence of a commit.

With a disposable test database selected, run

```sh
go test -p 1 -race -v -count=3 -tags integration -timeout=5m \
  -run '^Test(FileStreamHTTP|PublicationCredentialHolder|PublicationCredentialRotation|PublicationHolderPage)' \
  ./internal/machines ./internal/httpapi
```

At `b1e323f02` the administrator audit check, default and integration vet,
24 runtime guards and the host-path inventory passed. The CLI tests at
`3e6ccc035` used a local HTTP fixture. The real provider, installed holder
inventory and rotation policy remain open. No enforcement default changed.
