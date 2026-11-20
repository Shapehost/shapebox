# Lab parent capacity observer (M5 W2 and W3 pre-checks)

Used only by the [M5 installed transition runbook](../../../docs/runbooks/m5-lab02-installed-transition.md#ap-parent-capacity-pre-check-before-w2-and-before-w3)
(gap **G19**). lab02's data disk is a **sparse** raw file on the lab parent
(`agents-cloud-m0-02/data.raw`, 96 GiB virtual). "Fully allocated" inside lab02
(G3's `posix_fallocate` image) reserves nothing on the parent, so the parent's
own free space is checked, read-only, before W2 and again before W3.

This observer is **separate from `parent-observe.py`**. That collector (on the
Mac, `$TOOLS/parent-observe.py`, sha256 `9c2fc155…`) stays the unchanged
comparison baseline of every runbook; nothing here changes it or its output.

| File | Runs on | What it does |
| --- | --- | --- |
| `../m5_parent_capacity.sh` | Mac, `/bin/bash` 3.2 | `m5_parent_capacity.sh <new-evidence-dir> <observe.py sha256> [threshold-gib]` (default 30). Refuses (exit 2, nothing sent) on a bad or existing evidence directory, a payload hash that differs from the argument (its pin row), or a threshold outside 1..9999 GiB. Sends `observe.py` once over the strict SSH path of `parent-observe.py` (`root@192.168.50.141`, `BatchMode=yes`, `StrictHostKeyChecking=yes`, plus a connect timeout, keepalives and no forwarding) as `python3 -I -B - <threshold_bytes>` with the file on stdin; bounded by `PCAP_TIMEOUT_S` (default 180 s). Saves `observe.py` (the copy that is sent, re-hashed after copying, so the bytes sent are the bytes checked), `request.txt`, `parent-capacity.txt` (raw output), `ssh-stderr.txt` and `result.txt` (0600, directory 0700); SSH's stdout and stderr files are capped at 1 MiB each (`ulimit -f`), and a larger output stops SSH and fails the check. Rechecks the output on the Mac (≤ 65536 bytes and 400 lines; one `threshold_bytes=` equal to the request, one `margin_bytes=`, one `problems=`; for `true`, `problems=none` and `margin_bytes ≥ threshold_bytes` recomputed in bash). Prints the payload's lines (control bytes masked), `mac_check=pass|fail:<reason>`, and last its own verdict `parent_capacity_ok=true|false`. Exit 0 for true, 1 for false |
| `observe.py` | lab parent, its `python3` (3.6+, standard library) | Read-only: `virsh -r -c qemu:///system` (`pool-list`, `pool-dumpxml`, `dumpxml`, `domstate --reason`, `domblkerror`; lab01 and lab02 by pinned UUID, name and UUID checked), `qemu-img info -U -f <driver type> --output=json` (the format is the domain's `raw` or `qcow2`, never probed from guest-written bytes), `df -B1 --output=…`, `os.stat`; every tool runs under `LC_ALL=C`. Prints every pool and the filesystem holding it (`df`: source, type, size, used, avail, mount), each domain's state and disk errors, each disk's virtual size, allocated bytes (`st_blocks × 512`), apparent size and remaining possible growth, each disk's `<driver>` attributes (`name`, `type`, `cache`, `io`, `discard`, `detect_zeroes`, `error_policy`, `rerror_policy`) and, for lab02's disks, what a failed write and read do; per filesystem `margin = avail − remaining growth of the writable images on it`; `margin_bytes` (the smallest), `problems=` and last `parent_capacity_ok=` |

**Growth model.** raw: `virtual − allocated`. qcow2 without a backing file or
internal snapshot: `virtual + roundup(clusters × l2_entry, cluster) +
roundup(clusters × 8, cluster) + 8 × cluster − allocated` (an upper bound on
qcow2 metadata; `l2_entry` is 8 bytes, 16 with extended L2). A backing chain, an
internal snapshot, an external data file, a persistent bitmap, a corrupt image,
a `<transient/>` disk, a driver type other than `raw`/`qcow2`, a block disk or a
size that does not add up is refused (`problems=`), never guessed. A cdrom or
`<readonly/>` disk grows by 0 (one with another driver type is not opened).
Not modelled and not detectable read-only here: blocks shared by reflink or a
copy-on-write filesystem (an overwrite of a shared extent allocates anew), and
qcow2 clusters leaked by a crash; the threshold is the allowance for them.

**Error policies.** With no `error_policy`, libvirt passes nothing and QEMU's
block-backend defaults apply: `werror=enospc`, `rerror=report` (QEMU 10.2.1,
Ubuntu 26.04's version, `block/block-backend.c:368-369`, applied through
`hw/block/block.c:245`). An unset `rerror_policy` takes `error_policy`'s value
unless that is `enospc` (libvirt 12.0.0 `src/qemu/qemu_command.c:1533-1541`);
`read_error_action` prints that effective read policy.

**Verdict.** `parent_capacity_ok=true` only when every pool, domain, disk and
filesystem was observed and modelled, no domain is paused on an I/O error or
reports a disk error, lab02 is running, and `margin_bytes ≥ threshold_bytes`.

**No secrets.** The domain XML is parsed in memory on the parent and never
printed. Only the fields above leave the parent; enumerated `<driver>` values
outside libvirt's enumerations print as `invalid`; every other value has a fixed
form (otherwise `invalid`), a value is at most 255 characters and a line at most
600 (a longer one fails the check as `line_truncated`).

Tests: `/usr/bin/python3 -B -m unittest discover -s scripts/lab -p test_m5_parent_capacity.py`
(fake `ssh`, `virsh`, `qemu-img` and `df`; real sparse files; `/bin/bash` 3.2).
