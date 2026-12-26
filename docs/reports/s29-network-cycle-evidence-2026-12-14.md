# Network cycle acceptance, 14 December 2026

The [count test](../../scripts/lab/test_checkpoint_network_cycle_count.py)
previously obtained a 100-cycle proof by appending 98 empty objects to
two managed and two network observations. The new regression places
the empty rows between valid endpoints and sets the claimed verification
count to 100. Eleven cases failed before the changes at `d7d58c961`.

## What changed

- The [guest count check](../../scripts/lab/checkpoint_network_cycle_count.py)
  requires the exact verification count and consecutively numbered
  network observations paired with the managed machine generations.
- The [controller](../../scripts/lab/checkpoint_network_witness_controller.py)
  requires sequence zero before starting the launcher. Before issuing
  acceptance it now uses the same [cycle checks](../../scripts/lab/checkpoint_network_cycle_evidence.py)
  as [offline replay](../../scripts/lab/checkpoint_network_witness_replay.py).
  The final sampled sequence must cover the last guest acknowledgement.
- The [temporary directory tests](../../scripts/lab/test_checkpoint_network_witness_replay.py)
  passed a complete 100-cycle fixture through both paths. A sequence
  regression in cycle 50 left a failure marker, the original lab report,
  gate marker and collected samples, with no acceptance file. Replay
  also refused older-style receipts with a nonzero starting sequence or
  a final witness observation behind the guest.

## Verification

A clean archive passed all 79 network tests and 23 disk tests in a local
Linux container running Python 3.12.16 with networking disabled. The
container's default filesystem lacked `O_TMPFILE` support. A private
tmpfs for the synthetic bundles allowed the real staging checks to run.
On macOS, Python 3.9.6, 3.12.13 and 3.13.13 each passed 75 network
tests and skipped the four Linux-only bundle tests.

```sh
python3 -B -W error -m unittest discover -s scripts/lab -p 'test_checkpoint_network_*.py'
python3 -B -W error -m unittest discover -s scripts/lab -p 'test_checkpoint_disk_*.py'
```

A byte comparison against the parent of `d7d58c961` matched both valid
synthetic proof objects for 2 and 100 cycles, and the complete two-cycle
`acceptance.json` and `terminal-client.json` files. No retained receipts
were changed. Previously pinned bundles keep their original source pins.

These fixtures used no live host, external witness or guest. They cannot
verify witness secrets, actual network isolation or durable guest data.
[CKP-34](../security/findings-register.md#ckp-34) still requires installed
evidence under the [witness procedure](../runbooks/network-checkpoint-witness-controller.md).

## Managed RAM counter continuity

The earlier 100-cycle synthetic report contained no managed RAM counter
samples. The controller accepted it even when the process-continuity and
peer-preservation flags were explicitly false. The revised synthetic
report includes the observations recorded by the
[managed fixture](../../scripts/lab/managed_checkpoint_fixture.py).

The [shared verifier](../../scripts/lab/checkpoint_network_cycle_evidence.py)
now checks the managed observations independently of the network client's
own progress. It requires a positive integer counter that advances on
every resume, stable process ID and start ticks, the same boot ID as the
network rebind and an exact match between each post-resume observation
and the following cycle's starting observation. Guest time must not
regress. It must fall within the recorded host execution interval with
the fixture's three-second tolerance. Both completion flags must be true.

The [100-cycle tests](../../scripts/lab/test_checkpoint_network_cycle_count.py)
rejected 13 faults covering missing evidence, PID, start ticks, boot ID,
stalled or boolean counters, regressed guest time, out-of-range time,
reversed or infinite host bounds, a changed carried observation, and
false or numeric completion flags. Removing cycle 50's starting sample
preserved the failure marker, report, gate and collected samples without
publishing acceptance. The [offline replay tests](../../scripts/lab/test_checkpoint_network_witness_replay.py)
also rejected an older-style receipt with a missing observation even
after recomputing the report, terminal and acceptance digests.

The valid 2-cycle and 100-cycle fixtures produced byte-identical proof
objects with the old and new checks when given the same complete inputs.
All 81 network tests passed under CPython 3.12.16 on Linux ARM64 with
external networking disabled. On macOS ARM64 CPython 3.9.6, 3.12.14 and
3.13.13 each passed 77 tests and skipped four Linux-only tests.

```sh
python3 -B -W error -m unittest discover -s scripts/lab -p 'test_checkpoint_network_*.py'
```

These checks establish consistency within synthetic evidence. The test
used no guest, remote network, live witness or installed workflow. No
historical artifacts were changed. L08N remains open.

## Historical collection and final cleanup, 15 December 2026

At `31047c669` the synthetic 100-cycle report passed with one final
checkpoint pin and no historical collection receipts. The joint strategy
[collects the prior checkpoint](../../scripts/lab/managed_checkpoint_fixture.py)
after each successor. The [cleanup producer](../../internal/machines/checkpoint_cleanup.go)
retains pins for collected checkpoints too.

The [shared check](../../scripts/lab/checkpoint_network_cycle_count.py)
now requires one sorted pin per distinct checkpoint, including the final
one. Each later cycle must show removal of the preceding artifacts and
backing. The check compares the machine, adjacent manifests, resumed
runtime, source exit and earlier manifest digest against the reported
chain and cleanup pins. It compares recorded digests without rehashing
the Go manifests or proving physical deletion.

The unmodified reader accepted 16 inconsistent reports and a replay
missing the collection receipt after recomputing the public hashes.
The new checks refused all 17. When cycle 50 lacked its receipt, the
controller retained the failure marker, report, gate and collected
samples without publishing acceptance. Both 2 and 100 complete synthetic
cycles passed. The following 31 tests passed on macOS ARM64 under
CPython 3.11.15, 3.12.13 and 3.13.13.

```sh
cd scripts/lab
python3 -B -W error -m unittest test_checkpoint_network_cycle_count \
  test_checkpoint_network_witness_controller test_checkpoint_network_witness_replay \
  test_checkpoint_joint_flow
```

Preserve older reports under their original review process. Rebuild the
inventory before any new run. These checks grant no installed L08N credit.

## Historical collection results, 15 December 2026

The shared reader now checks the collected manifest and retired ownership
record against the collection command, prior cycle and cleanup pin. It
compares both exit proofs, the resumed runtime, resume identity and
disposal references. The command identity starts with an empty digest.
[Go fills that field](../../internal/hostruntime/persistent_checkpoint.go)
in the ownership record with the command digest recorded on the runtime.

A temporary Go test serialized the [ordinary](../../internal/hostruntime/checkpoint_collect_test.go)
and [retry](../../internal/hostruntime/checkpoint_collect_disposal_binding_test.go)
fixtures after checking each result with Go's `ValidFor`. Both passed
the Python collection check in synthetic two-cycle reports. This exercise
used synthetic final pins. The reader compares recorded fields and does
not independently recompute Go hashes or verify physical deletion.

The focused command above passed 33 tests on CPython 3.11.15, 3.12.13
and 3.13.13, including replay with the nested collection removed and
public hashes recomputed. The wider network suite on 3.11 passed 95
tests and skipped five that require a root-owned Linux bundle. No
installed run or witness was involved.

## Joint clock observations, 16 December 2026

At `1a3ba6209` the controller accepted five synthetic reports whose
counter and writer clocks each passed separately. Four reports placed
overlapping host observation intervals at different points in the run.
In the fifth, the writer reported a guest time one second earlier than
the immediately preceding counter reading, within its own tolerance.

[Controller acceptance and offline replay](../../scripts/lab/checkpoint_network_cycle_evidence.py)
now follow the [managed fixture](../../scripts/lab/managed_checkpoint_fixture.py).
It reads the counter once at startup. Each cycle then records the active
writer before suspend, the counter after resume and the writer after
resume. The next cycle carries forward the previous counter reading
without taking a new sample. Successive host intervals must finish by
the start of the next probe. Guest seconds may repeat but cannot decrease.

The focused command above passed 39 tests on CPython 3.11.15, 3.12.13
and 3.13.13, including all five refusals, replay of an overlap with public
digests recomputed and successful synthetic 2- and 100-cycle runs.
On 3.12.13, `python3 -B -W error -m unittest discover -p 'test_checkpoint_network*.py'`
from `scripts/lab` passed 101 tests and skipped five requiring a root-owned
Linux bundle. This checks recorded sample order only. It cannot establish
clock stability between probes, actual correction after pause or recovery
of an installed session. M0-08 remains open.

## Joint workload startup, 16 December 2026

At `07ba3d795` the controller accepted synthetic reports that assigned
the writer's PID to the counter, started the counter after the writer,
or recorded sequence one as the first advancing network receipt.
The [managed fixture](../../scripts/lab/managed_checkpoint_fixture.py)
starts the counter first. The [network strategy](../../scripts/lab/checkpoint_network_fixture.py)
starts the client and observes two positive, increasing sequences before
delegating to the disk writer. All three services run in the same guest.

Controller acceptance and replay now require three distinct guest PIDs,
ordered process start ticks and a first retained sequence of at least two.
The checks allow equal start ticks and do not infer start order from PID
numbers. They check consistency of the retained evidence. The first
unrecorded network observation cannot be reconstructed from the report.

The focused suite passed 42 tests on CPython 3.11.15, 3.12.13 and 3.13.13.
On 3.12.13 the wider network suite passed 104 tests and skipped five
requiring a root-owned Linux bundle. Both runs used synthetic evidence.
M0-08 still needs installed evidence.

## Network ledger byte counts on 26 December

The [reader](../../scripts/lab/checkpoint_network_cycle_evidence.py)
checks the exact growth of each sampled ledger when the client sequence
advances by one. The Go client appends a compact receipt and one newline
to each ledger. For gaps the reader counts digits in each sequence range
and allows each unseen UTC timestamp either zero or two through ten
extra bytes for fractional seconds. One extra byte alone is impossible.
These bounds cannot reconstruct or authenticate unseen rows.

The [Go and Python test](../../internal/labnetwork/python_receipt_test.go)
used a loopback witness and the real client. The two 11-row files matched
each other and the acknowledged count. Python accepted each row's length
and the combined growth from sequence 8 to 11. It refused both one-byte
changes to each individual length. Both interoperability tests passed
under the race detector. Both files used the same local filesystem.

The Python network suite passed 108 tests with five root-owned Linux
bundle tests skipped. It includes a synthetic 100-cycle run and a refusal
after changing the ledger length in cycle 50. Installed network continuity,
separate filesystems and independent witness evidence still require L08N.

## Witness profile on 26 December

The cycle reader at `38350dc92` accepted four inconsistent synthetic
records. One had a text placeholder for process start, one a receipt
dated 31 February, one consistent 4,096-byte exchanges and one a reused
prefix digest after growth. The current reader rejected all four and
accepted the unchanged control. The checkpoint launch explicitly requests
the witness's existing 32,768-byte setting. The generic protocol test
still uses 4,096 bytes.

The [loopback test](../../internal/labnetwork/python_receipt_test.go)
checked the actual Go process timestamp, eleven receipt timestamps and
the exchange size in Python. Both interoperability tests passed with the
race detector. The Python network suite passed 113 tests and skipped
five Linux bundle cases. No installed checkpoint, separate storage,
independent witness or live command approval is established.

## Host runtime continuity on 26 December

At `f01235a2e`, controller acceptance passed two inconsistent final
resumes in both two-cycle and 100-cycle fixtures. One machine was
stopped. The other repeated the previous VMM's PID and start tick.
The [joint checks](../../scripts/lab/checkpoint_network_cycle_count.py)
now require a running machine on each resume, an unchanged host boot,
the previous runtime at the next source exit and a fresh VMM identity.
The guest counter and witness client must still retain their identities.

The [tests](../../scripts/lab/test_checkpoint_network_cycle_count.py)
also refuse reuse of the initial or first resumed VMM, missing state,
changed host boot, a boolean start tick, changed machine owner and a
malformed source exit digest even when all copies agree. The receipt
check validates digest syntax only. A repeated PID with a new
start tick passed. The Python network suite passed 115 tests and
skipped five Linux bundle cases. All 12 joint tests passed.
L08N and M0-09 still require installed evidence.
