# Isolated lab data disk expansion, 2026-11-15

The isolated `agents-cloud-m0-01` data disk was expanded online from 144 GiB
to 160 GiB. This restores the managed checkpoint fixture's existing 64 GiB
free-space prerequisite without deleting retained failed-run artifacts or
lowering that prerequisite. It does not satisfy the larger Android managed
acceptance capacity contract.

## Verified target and reserve

- Parent: existing SSH target `root@192.168.50.141`, strict host verification.
- VM UUID: `7d884427-4524-4109-a73b-fc847229a72d`.
- Target: `vdb`, raw file `/var/lib/libvirt/images/agents-cloud-m0/data.raw`.
- Guest filesystem: whole-device XFS `/dev/vdb`, mounted at
  `/var/lib/agents-cloud`, UUID `193de8bd-a598-481d-82a9-f554f3e7b368`.
- Old/new sizes: 154,618,822,656 / 171,798,691,840 bytes.
- Immediately before growth, allocated backing-file bytes were 134,774,525,952
  and parent available bytes were 258,603,659,264. Full future allocation of
  the enlarged image would leave 221,579,493,376 bytes on the parent, above
  the unchanged 107,374,182,400-byte (100 GiB) reserve.

The operation verified the VM XML, exact raw backing path, old capacity and
reserve before using `virsh blockresize` with `160GiB`. The guest then verified
its hostname, unchanged boot ID, mounted source, filesystem UUID and new block
capacity before `xfs_growfs /var/lib/agents-cloud`. No partition recreation,
formatting, shrinking, VM reboot or parent filesystem modification was needed.
Libvirt documents live resizing through
[blockresize](https://www.libvirt.org/manpages/virsh.html#blockresize).

## Results and boundaries

XFS data blocks increased from 37,748,736 to 41,943,040. Guest free space was
78,299,693,056 bytes afterward. The actual managed storage preflight and the
service fixture's complete pre-provisioning checks passed. Parent running
containers, running services, normalized firewall and VM UUID matched the
pre-run baseline. Retained disks and recovery roots were not removed.

Private evidence: `/Users/cristian/.local/share/agents-cloud-lab-grow-160g-t8volbg6`,
including the capacity plan, original domain XML, parent/guest command results
and preservation comparison. No credentials are stored in this document.

The earlier `8cff6bd` network attempt failed on an empty tracked source file;
PR #171 corrected that source-inventory check. The first `d3d474c` attempt
passed source preflight but exited before fixture report creation because
free space was below 64 GiB. It did not establish network acceptance. A new
attempt with separate controller/launcher directories was started after
growth using the same verified candidate `candidate-78g5LhHN` and unchanged
guest binary. Its QGA PID was 63403 and was observed live; terminal success,
network continuity and final typed cleanup remain unproven at this record.
The earlier disk100 acceptance remains failed despite its 100 verified cycles.
