# Publication fixture service paths, 14 December 2026

At `cc0664b09`, the [publication observer](../../scripts/lab/publication_crash_fixture.py)
and its cancellation, import abort and memory callbacks use the current
[installer layout](../../internal/serviceinstall/plan.go). Previously
they addressed the former service names or expected the executable in
the former release directory. The [split-service fixture](../../scripts/lab/service_split_smoke.py)
installs the following layout.

| Object | Expected location or name |
| --- | --- |
| Node and helper | `shapebox-node.service` and `shapebox-helper.service` |
| Node executable | `/opt/shapebox-services/releases/<SHA-256>/node-agent` |
| Node configuration | `/etc/shapebox-services/node.json` |
| Node cgroup | `/sys/fs/cgroup/system.slice/shapebox-node.service` |
| Helper socket | `/run/shapebox-helper/helper.sock` |
| Lab state on the host | `/var/lib/agents-cloud/service-agent` |
| State visible to the service | `/var/lib/shapebox-node` |

The [candidate fixture](../../scripts/lab/linux_product_fixture.py) writes
the backend file under the host state directory for the original
publication mode. The fresh runtime mode uses the
[installer configuration](../../internal/serviceinstall/publication_config.go)
under `/etc/shapebox-services`. The two modes retain separate checks.
The [memory probe](../../scripts/lab/node_memory_pressure.py) still
requires its original lab01 hostname and UUID. No authorization for a
different machine follows from this path update.

## Local verification

The [path tests](../../scripts/lab/test_publication_service_paths.py)
read the installer constants, exercise all five callback constructors
and simulate systemd and process observations. They reject a foreign
unit fragment, extra drop-ins, a different executable and malformed
release digests. The 82 tests below passed on macOS and in an isolated
Linux container with networking disabled.

```sh
cd scripts/lab
python3 -B -W error -m unittest test_publication*.py test_node_memory*.py \
  test_resource_envelope_fixture.py test_runtime_install_fixture.py
```

A temporary Git merge tree with the separate admission changes from
[PR #1124](https://github.com/Shapehost/shapebox/pull/1124) at `b8d51d455`
also passed all 95 Linux tests after adding `test_paired_snapshot_fixture.py`
and `test_lab_oneshot_units.py` to the command.

These checks used simulated faults. No live service was stopped, no
memory pressure was induced and no publication was transferred. M4-02
still requires installed recovery evidence on the selected release.
