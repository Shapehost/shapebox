# Lab runtime API driver

Build inside the isolated Linux lab using `go build -o /opt/agents-cloud-lab/lab-runtime ./cmd/lab-runtime`. This command operates an already-running Firecracker API socket. It does not create a process, authorize a tenant, manage disks, stop a runtime, or fence another host. Use only sockets created by the owned M0 harness.

Examples, with paths replaced by the current harness run's verified paths:

```sh
lab-runtime --socket /absolute/jail/root/api.socket --action inspect
lab-runtime --socket /absolute/jail/root/api.socket --action pause
lab-runtime --socket /absolute/jail/root/api.socket --action snapshot --memory-path /memory.bin --state-path /state.bin
lab-runtime --socket /absolute/new-jail/root/api.socket --action load --memory-path /memory.bin --state-path /state.bin
lab-runtime --socket /absolute/new-jail/root/api.socket --action resume
```

The socket path is an outer-lab path. Memory and state paths are absolute **inside the VMM jail**. Snapshot/load path validation does not replace the harness's ownership and symlink checks. Each invocation has a 30-second total deadline, configurable with `--timeout` up to 5 minutes. No request is retried. A deadline is an ambiguous outcome that the harness must reconcile before continuing.

`inspect` emits instance JSON. Other operations re-inspect the VMM and emit an API acknowledgement plus observed instance state only when the expected state matches. Snapshot requires Paused before execution; load requires Not started. Both finish Paused; resume finishes Running. A failed post-mutation inspection is still an ambiguous mutation, not a rollback. These checks do not establish guest readiness or off-host durability. Load always leaves the VMM paused, with file-backed memory and no dirty-page tracking or clock advancement requested. The harness must prepare matching writable disk generations, preserve immutable memory backing files, prove exclusive execution ownership and run recovery hooks. Only then may it issue a separate resume request. Pause alone is not a demonstrated multi-disk I/O consistency protocol.

This is a development tool. It intentionally has no general arbitrary-action endpoint, shell execution, or runtime process control. Production commands require the control-plane operation/generation/authorization model described in the implementation plan.
