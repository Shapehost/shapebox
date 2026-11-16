# First-resume GDB observation failure and bounded diagnostics

The frozen f5b8f61 two-cycle run `service-split-13345ca8d8d1` is terminal failed.
Root observed QGA68666 exit1, managed stage `resume_1`, zero accepted cycles,
`GDB observation deadline or exit`, and separate cleanup error
`Scoped reboot fixture command failed: vmctl`. Cleanup is false and state remains
retained. No restart, two-cycle acceptance or successful cleanup is credited.

The retained observer receipt has `helper_detached=true`, establishing that the
constructor returned and final detach was credited. CP current resume operation
`5d170a95714ccae24b6d384354903f36` remains pending/resuming. Its durable resume
intent was created at23:54:08.135857 UTC; the incomplete released marker is timed
23:54:29.154998Z. Root observed restored root/data/memory/state copies and binary,
kernel and initrd copies by23:54:14.8537, but no operation prepared/launched or
checkpoint-network stage/ACK files at the examined locations.

These observations are consistent with expiration of the20-second breakpoint
wait after resume admission. The frozen error message also covers GDB exit, so
it cannot prove timeout versus exit. The copy boundary precedes network namespace
creation/setup and ownership preparation in host runtime; absence of later files
is not proof of which subsequent operation failed or stalled. Namespace and
persistent-network inspection remains separate root-owned diagnosis. The cleanup
failure has not been established as the same defect.

The prepared observer change records only fixed diagnostic stages, total/stage
elapsed milliseconds, command-token and event-kind counters, bounded byte/line
counts, classified failure kind and debugger exit status. It distinguishes
reader deadline, debugger exit, stream end and command refusal. The first failure
snapshot survives later interrupt/detach errors. No raw MI text, frame arguments,
commands, stderr or environment is copied into the diagnostic. Existing stream
and event bounds remain; all MI, breakpoint and alarm timeouts are unchanged.

Constructor cleanup errors and final detach/publication errors no longer replace
the original exception. A shared diagnostic carries constructor-stage cleanup
outcome into the released receipt even if construction did not return. Secondary
errors remain classified separately; incomplete observation or failed detach
still cannot establish acceptance. If publishing the released file fails, the
in-memory report progress retains the failure classification without masking the
primary error.

Validation: `python3 -m unittest discover -s scripts/lab -p
 'test_checkpoint_gate_*.py' -v` passed19 tests in0.086s. New tests exercise real
OS pipes/selectors with fragmented and delayed matching-token records, partial
record timeout, mocked process exit, command refusal and explicit secret-marker
exclusion. They also verify exact primary-exception preservation through actual
constructor cleanup failure and observer detach/publication failure. Existing
initial-stop ordering, wrong breakpoint/signal and pidfd detach tests pass.
These are local reader/cleanup contracts, not fresh GDB attachment to a real Go
helper, a fix for the underlying resume stall, or network acceptance.
