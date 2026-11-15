# Completed-run terminal receipt wire contract

Source inspection after the e604 failed-run investigation found a second receipt
field mismatch: `checkpoint_network_terminal.py` expected `RunID`/`Sequence` in
its completed client's receipt, while production `ExchangeResponse` JSON uses
`run_id`/`sequence`. This would prevent successful-run terminal derivation and
completed-run endpoint rotation even after the primary progress validator fix.
No completed network run is claimed from this source finding.

The correction uses the actual wire keys, requires a receipt object and an integer
sequence, and rejects uppercase-only aliases and wrong run/sequence. The report
hash, `acceptance.completed`, `report.passed`, `cleanup_verified`, exact2/100 cycle
counts, exited owners, released holds, same-RAM process identity, changed-network
binding and typed delete/cleanup identity checks are unchanged. Failed e604
reports cannot be converted into successful terminal evidence by this correction.
Failed-witness archival remains a distinct operation with its own terminal proof;
there is no successful-report fabrication or relaxation of the rotation gate.

## Tests and scope

The existing actual Go/Python interoperability test now feeds the same production
Go-signed and marshaled `ExchangeResponse`/`ClientProgress` into the real terminal
adapter inside an explicitly synthetic completed report. It proves wire
compatibility, not real runtime completion. It also refuses failed report/cleanup
states and uppercase receipt aliases. The independent Python tests retain foreign
cleanup/binding/hold/count/report-hash negatives and add failed acceptance/report,
missing/wrong receipt, changed identity/sequence and Boolean-sequence rejection.

- `go test -race ./internal/labnetwork -run
  '^TestPythonWitnessReceiptInteroperability$' -count=1 -v`: pass without skips,
  package1.331s.
- `python3 -m unittest discover -s scripts/lab -p
  'test_network_endpoint_rotation.py'`: six non-root tests passed; four existing
  root-only endpoint mutation-fixture tests skipped on this native host. Those
  skips are not executed endpoint-rotation evidence. No rotation mutation source
  was changed in this slice.
- `git diff --check`: pass.

No Go production code, binary protocol, HMAC format, endpoint service/credential,
run identity, archive or deployed state changed. Fresh actual two-cycle network
acceptance, then separately fresh100-cycle acceptance, remain open gates.
