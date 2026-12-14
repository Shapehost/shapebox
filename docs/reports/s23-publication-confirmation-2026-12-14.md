# Publication transaction checks on 14 December 2026

At `199890175` the [PostgreSQL regression](../../internal/machines/publication_delivery_commit_integration_test.go)
returned provisional values at the store boundary after rollback and
after a successful commit with a lost reply. The two paths, verification
and cancellation, produced 44 nonzero return values across the injected
errors. These include replay and discovery flags. No live backend was used.

At `0300ebfba` the store checks the commit result before returning
admission and replay, publication metadata and lists, dispatch commands,
grants, verification results, cancellation lookup and drain receipts.
Retries retain one publication, one dispatch and the original command
identity. Admission and verification each add one audit record. Staging
and remote charges remain held pending separate release evidence.

The focused race selection passed all 11 top-level cases three times on
disposable PostgreSQL 16.16. It covered both paths, the cancellation and
verification race, cancellation refusals, outbox failures and historical
format tests. The database was shut down and removed. This evidence does
not measure installed transfer, storage durability or remote cleanup.
