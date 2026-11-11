# Delegated runtime cgroups — verification pending, 11 November 2026

The implementation targets supported systemd-owned controller delegation for the installed helper. The adapted fixture declares the exact service cgroup root, waits for product provisioning and verifies effective controllers without manually writing root delegation. No actual run or reboot acceptance is claimed yet.

Python compilation passed for `scripts/lab/managed_smoke.py` and `scripts/lab/service_split_smoke.py`. The final mechanism uses helper-written/read-back leaf limits and atomic `UseCgroupFD`/`clone3` placement, with all jailer cgroup flags removed; unsupported placement fails closed. Systemd may enable ancestor controllers, while application/jailer ancestor writes are forbidden. Product tests and two consecutive complete fixture passes, helper restart/cleanup, source-bound receipts and parent comparison remain pending. See the [contract](../architecture/delegated-runtime-cgroups.md).

The repeated missing-CPU-delegation setup failures are motivation, not proof this change resolves them. Existing guests and parent applications must remain untouched outside the owned fixture. Full milestones remain open.
