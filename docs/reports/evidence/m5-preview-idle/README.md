# Private-preview warm idle/wake evidence

The original results are retained unchanged. Acceptance is revision-specific.

| Directory | Source/run | Outcome |
| --- | --- | --- |
| `pre-image-validation-failure` | `4635249` | Python source-text assertion failed before image/runtime creation; later replaced with executable parser checks. |
| `runtime-attempt-1` | `afaf352`, `service-split-4501f4abba2f` | Minimal guest binary lacked preview flags; initial browser deadline failed; normal cleanup and independent preservation passed. |
| `runtime-attempt-2` | `3552310`, `service-split-0a187d022a28` | Initial browser/natural checkpoint passed, foreign-project response was 503, suspended receipt absent; runtime and normal cleanup failed. Separate signed maintenance then removed owned resources. |
| `accepted-runtime` | `2148152`, `service-split-840681c8db2b` | PASS 588.277584s, all 25 browser checks, one same-process/RAM warm cycle, typed collection and normal cleanup. |

`accepted-runtime/runtime-result.json` contains the original detailed application, RAM, clock, disk, checkpoint and cleanup results. `source-manifest.json`, `binary-pins.json`, and `vertical-runtime-validation.log` bind the executed input and before/after checks. The initial/suspended/wake browser receipts, images, console classification and security/cleanup records are separate observations. `guest-final-state.json` and `parent-preservation.json` independently verify teardown and current parent equality. Historical-baseline booleans inside parent snapshots are not the current before/after comparison.

`runtime-attempt-2/maintenance-typed-retry.log` records signed collection, peer deletion and strict history verification. `maintenance-finalize-attempt2.log` records later normal network recovery and explicit disposal of the disposable fixture schema, not normal CP lifecycle-release receipts. The original result remains failed. Earlier maintenance execution/import refusals remain in their own logs. The archived maintenance source contains non-secret paths and metadata pins, never private key contents or grants.

`archive-index.json` hashes every other archived file, including this inventory. Local HTTPS certificate handling does not prove public trust or independent-host durability. Console records retain expected denial responses, fixture favicon 404s and verbose DOM diagnostics; no zero-error claim is made.
