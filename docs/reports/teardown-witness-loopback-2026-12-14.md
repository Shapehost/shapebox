# Assignment witness over loopback TLS, 14 December 2026

**S04 and INS-46 remain open.** At `3b8f3428c99e20d671a91cfd9836f57c5a9212f7`,
a test connected the private [assignment responder](../../internal/machines/teardown_assignment_witness.go)
to both the [control-plane verifier](../../internal/machines/teardown_assignment_authority.go)
and [node reader](../../internal/nodeteardown/inventory_freshness.go).
All nine cases passed three times with the race detector on macOS ARM64
and Go 1.27.3. None skipped.

## Scope

The [test overlay](../../internal/teardownproof/assignmenttest/testdata/overlay.json)
adds two virtual Go test files to `machines` and a temporary verification
helper to `nodeteardown`. An external test bridges the packages because
the node imports `machines` indirectly. Ordinary builds and tests omit
all three files. The overlay supplies no installation or CLI command.

The [fixture](../../internal/machines/teardown_assignment_authority_test.go)
has a three-event audit chain with one machine creation, an accepted
deletion and its completion. The responder retains row two. The verifier
checks the records and the assignment digest between two challenges.
The test passes that reviewed head directly to a synthetic authority in
memory. The node calls `inventoryWitness.source` three times, each with
a new nonce. A successful round trip requires five different challenges,
ten history reads and five signatures.

Each request used a new TLS 1.3 connection to a loopback listener with
an ephemeral CA and separate server and client certificates. The test
required a verified client chain and the allowed leaf. The Ed25519
witness, inventory and execution keys were distinct from the TLS keys.
The request contained only the node ID and a 32-byte nonce. The
[test transport](../../internal/teardownproof/assignmenttest/testdata/loopback_test.go)
accepted canonical JSON up to 4,096 bytes and used no proxy or redirect.

## Final observation

Every case first completed both control-plane challenges and the first
two node challenges. The last observation gave these results.

| Change | Result |
| --- | --- |
| None | The node accepted the unchanged head. |
| Replay the previous successful reply | The same signature failed on a new challenge. |
| Return the retained two-row history | The signature verified for the new nonce. The node refused the older tip. |
| Change history after signing | The responder withheld the signature and returned HTTP 409 with an empty body. |
| Request another node | The responder returned HTTP 409 without reading history or signing. |
| Disable the reviewer | The node refused before making a fifth request. |
| Present a different leaf issued by the trusted CA | The handler returned HTTP 403 before calling the responder. |
| Omit the client certificate | No fifth request reached the handler. |
| Require a different server name | No fifth request reached the handler. |

Every refused observation returned an empty authority. The wrong-name
test changed only the TLS identity check. The destination stayed on
loopback.

## Reproduction

Run from the repository root with dependencies already cached. Confirm
that the nine subtests run on each repetition. An ordinary test command
without the overlay does not include them.

```sh
export GOPROXY=off GOTOOLCHAIN=local
overlay=internal/teardownproof/assignmenttest/testdata/overlay.json
go test -v -race -count=3 -overlay="$overlay" -run '^TestAssignmentWitnessLoopback$' ./internal/machines
go vet -overlay="$overlay" ./internal/machines
go test -race -count=1 -run '^Test(TeardownAssignmentAuthority|TeardownAssignmentWitness|InventoryWitnessSource)$' ./internal/machines ./internal/nodeteardown
go test -count=1 ./internal/machines ./internal/nodeteardown
```

Vet, the three existing race tests and both ordinary package suites passed.
The exercise used no database, independent storage, real node identity or
locked workspace. A shared stale view across the retained checkpoint,
authority and witness remains a risk. Independent custody, authenticated
head delivery, review under the installed lock, revalidation at apply,
teardown and reinstall still need separate evidence.
