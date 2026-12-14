# Command receipts and lifecycle requests on 14 December 2026

At `c6ac6338b` the [PostgreSQL regression](../../internal/machines/lifecycle_delivery_commit_integration_test.go)
reproduced 18 provisional results. The driver completed the transaction
in one of two ways before reporting an error. It either rolled back or
committed without returning the acknowledgement. Both outcomes produced
the same incorrect results at the store boundary.

| Operation | Required outcome on error | Confirmed retry |
| --- | --- | --- |
| [Command selection and receipt](../../internal/machines/delivery.go) | No command or receipt | Redelivery only after a rolled-back receipt. The original hash and receipt survive a confirmed replay. |
| [Stop](../../internal/machines/stop.go) | No admission, replay flag or grant | One audit entry and one operation identity for the same key. The grant references the pending stop. |
| [Delete](../../internal/machines/deletion.go) | No admission, replay flag or grant | One audit entry and one operation identity for the same key. The grant references the pending deletion. |

The tests check the original create reservation, the absence of duplicate
audit events and continued disk holds before completion. They exercise
the store directly. They do not establish that the HTTP handler previously
sent provisional responses.

With `a82d2e92a`, five top-level cases passed three times with race
detection on disposable PostgreSQL 16.16. This includes the existing
interrupted create and delete settlement, stop completion and deletion
authorization tests. The cluster stopped and the fixture was removed.
The shared result helper also covers restore and checkpoint operations.
Installed guest recovery remains open.
