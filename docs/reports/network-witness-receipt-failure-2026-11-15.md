# Network witness receipt wire-contract failure

The installed two-cycle run `service-split-e604b665fb5a` at exact source
`b31c215c224fe2a5676b5e7bc57ac4010cd7fdd3` terminated with
`Invalid deterministic witness receipt`. Its report records both authenticated
uploads successful, a successful bidirectional peer-isolation observation and
zero completed network/disk cycles. Root separately reported141 witness exchanges.
This is traffic evidence only; no checkpoint/restore cycle is credited.

The immutable original report is retained at
`/Users/cristian/.local/share/agents-cloud-network-final-b31c215-mlzbjblb/result-e604b665fb5a.json`,
SHA256 `a8f0a4adb5462b062096cc59b7f13b3ae1c254287370d931dbbe1fcfddc19bc0`.
Its final CP capture is complete. `cleanup_verified=false` and
`retained_for_recovery=true`; cleanup failed separately with
`Scoped reboot fixture command failed: vmctl`. Root reports no active Firecracker
or original QGA process, but that does not establish typed resource release or
safe teardown. No retained root, schema, witness state or identity was changed by
this investigation. The cleanup failure's cause remains separate and unresolved
by this fix.

## Confirmed source defect and correction

`internal/labnetwork/protocol.go` declares `ExchangeResponse` with JSON tags
`version`, `run_id`, `sequence`, `payload_sha256`, `response`, `response_sha256`,
`committed_at` and `mac`. `ClientProgress` embeds that exact response under
`receipt`. The Python `validate_progress` expected capitalized Go field names,
so a correct wire response could never pass its deterministic-receipt check.
The prior Python-only test built a capitalized object and duplicated the mistake.

The correction reads only the actual snake_case wire names. The separate signed
request/response canonical messages retain their existing capitalized fields,
matching Go's signing structs. Deterministic request/response bytes and hashes,
UTC timestamp syntax, scope/counters, and constant-time HMAC verification remain
required. No endpoint protocol, client binary, credential, request limit, gate,
cleanup action or runtime policy changes.

## Validation

- `go test -race ./internal/labnetwork -run
  '^TestPythonWitnessReceiptInteroperability$' -count=1 -v`: pass, no skip,
  package1.320s. The test builds the production Go `ExchangeRequest`, signs the
  actual `ExchangeResponse`, verifies it with Go, marshals real `ClientProgress`
  JSON, then feeds it to the actual Python validator. A public synthetic test key
  is used; no deployed witness credential is read.
- The same cross-language test rejects changes to version, run ID, sequence,
  request/response hashes, response bytes, timestamp and MAC, rejects a wrong key,
  and rejects uppercase-only aliases. It checks the resulting summary excludes
  response contents and secrets.
- `python3 -m unittest discover -s scripts/lab -p
  'test_checkpoint_network_fixture.py'`: seven tests passed in0.004s, including
  existing scope/counter/restore binding checks with corrected wire fixtures.
- Fresh installed network acceptance and retained-root recovery remain pending.
  Passing the validator contract does not retroactively pass the failed run.

## Final source review and integration composition

Root reviewed exact implementation `6f8875738ef88df4dabdade0421ef4ccfdb15035`
with no blocking findings and independently reran the Go/Python interoperability
race test (package1.393s) and all seven Python tests successfully. The branch was
then composed with integration `220d8a91b3245b36212a3671129bd15fef2773e1`;
the sole conflict was the tracker introduction. Both existing terminal/first-
exchange evidence and the receipt correction were retained. The production
receipt correction and interoperability test did not change during composition.
