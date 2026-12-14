# Recovered Android kernel metadata, 14 December 2026

**The recovered file matches the M0 Android kernel byte for byte by SHA-256.**
The offline review read a copy of the complete file without booting it.
The [candidate receipt](evidence/m0-android/candidate-inputs.json),
[Linux smoke result](evidence/m0-android/kernel-nft-linux-smoke.json)
and [Android boot result](evidence/m0-android/android-7411828a221f.json)
all name the same digest. The latter two record successful runs with
cleanup. Those results belong to the historical M0 guests.

| Observation | Recovered value |
| --- | --- |
| File size | 44,594,720 bytes |
| SHA-256 | `19d685f5d909939b8ece6716b460847dff755c10bd1d70068169d4a54df56f5f` |
| Object | ELF64 little-endian x86-64 executable |
| GNU build ID | `d75fa007d2c7c0df6b424bf823360b422273c562` |
| Linux note of type `0x100` | `6.1.167-27.319.amzn2023.x86_64` |
| Release in the Linux banner | `6.1.167-agents-cloud-android-candidate+` |
| Compiler in the banner and `.comment` | Ubuntu GCC `13.3.0-6ubuntu2~24.04.1`, version `13.3.0` |
| Linker in the banner | GNU ld (GNU Binutils for Ubuntu) 2.42 |

The Linux note agrees with the release number in the
[recorded Amazon Linux tag](../architecture/android-kernel-candidate.md#current-profile-and-evidence).
The GCC version matches the first line of the saved compiler output.
The build number, timestamp and build identity agree with the fixed
values in the [builder](../../scripts/lab/build-android-kernel.sh).
The fixed time cannot date the compilation. The GNU build ID is an
additional identifier observed in this copy. The M0 receipt supplies
no independent build ID for comparison.

The ELF symbol table contains `binder_init`, `binderfs_kill_super`,
`system_heap_create`, `psi_init`, `nft_do_chain_ipv4`,
`nft_do_chain_ipv6`, `vsock_init` and `virtblk_probe`. These names
support the [recipe comparison](android-kernel-recipe-2026-12-14.md).
They cannot establish runtime behavior or the full kernel configuration.

## Reproduce the comparison offline

From the repository root, set `ANDROID_KERNEL` to an existing regular
copy of the recovered kernel. The first command checks repository pins
alone. The second checks the file size and digest before reading any
ELF structure. It prints only the selected ELF notes and metadata.
Neither command runs the kernel.

```sh
python3 -IB scripts/lab/android_producer_check.py --pins-only
python3 -IB - "$ANDROID_KERNEL" <<'PY'
import hashlib, json, stat, struct, sys
from pathlib import Path

def check(ok):
    if not ok:
        raise SystemExit("Android kernel comparison failed")

def record(name):
    return json.loads((Path("docs/reports/evidence/m0-android") / name).read_bytes())

m0 = record("candidate-inputs.json")
smoke = record("kernel-nft-linux-smoke.json")
boot = record("android-7411828a221f.json")
pin, = [row.split()[0] for row in m0["kernel_sha256sums"].splitlines()
        if row.endswith("  output/vmlinux")]
p = Path(sys.argv[1])
st = p.lstat()
check(stat.S_ISREG(st.st_mode) and st.st_size == 44594720)
raw = p.read_bytes()
check(len(raw) == st.st_size and hashlib.sha256(raw).hexdigest() == pin
      == smoke["kernel"]["sha256"] == boot["kernel_sha256"])
check(all(r["passed"] and r["cleanup_verified"] for r in (smoke, boot)))
check(smoke["kernel"]["source_commit"] == m0["kernel"]["source_commit"])
h = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
check(h[0][:7] == b"\x7fELF\x02\x01\x01" and h[1:3] == (2, 62) and h[11] == 64)
sections = [struct.unpack_from("<IIQQQQIIQQ", raw, h[6] + i*h[11])
            for i in range(h[12])]

def data(section):
    return raw[section[4]:section[4]+section[5]]

names = data(sections[h[13]])
by_name = {names[s[0]:].split(b"\0", 1)[0]: s for s in sections}
notes = data(by_name[b".notes"])
while notes:
    n, size, kind = struct.unpack_from("<III", notes)
    owner = notes[12:12+n].rstrip(b"\0")
    start = 12 + ((n + 3) & ~3)
    value = notes[start:start+size]
    if (owner, kind) == (b"GNU", 3):
        print("Build ID", value.hex())
    if (owner, kind) == (b"Linux", 0x100):
        print("Linux release", value.rstrip(b"\0").decode())
    notes = notes[start+((size + 3) & ~3):]

compiler = m0["kernel_compiler"].splitlines()[0].encode()
comment = data(by_name[b".comment"]).rstrip(b"\0")
check(comment == compiler.replace(b"gcc ", b"GCC: ", 1))
ro = data(by_name[b".rodata"])
start = ro.index(b"Linux version ")
banner = ro[start:].split(b"\0", 1)[0]
check(compiler in banner)
print(banner.decode().strip())
table = by_name[b".symtab"]
strings = data(sections[table[6]])
symbols = {strings[i:strings.index(b"\0", i)]
           for i, *_ in struct.iter_unpack("<IBBHQQ", data(table))}
check(set(b"binder_init binderfs_kill_super system_heap_create psi_init "
          b"nft_do_chain_ipv4 nft_do_chain_ipv6 vsock_init virtblk_probe".split()) <= symbols)
check(all(marker not in raw for marker in
          (b"IKCFG_ST", b"IKCFG_ED", m0["kernel"]["source_commit"].encode())))
print("Matched M0 kernel", len(raw), pin)
PY
```

## Remaining provenance checks

Neither standard embedded configuration marker appeared in the file.
The full recorded source commit was also absent as an ASCII string.
The recovered file alone cannot verify the M0 `final.config` digest,
authenticate the original source or reproduce the build. The
[producer directory check](../runbooks/release-n-lab02-install-tooling.md#check-the-android-kernel-and-redroid-outputs-offline)
still requires the source record, compiler output, both configurations
and builder copy alongside the kernel. No installed Android run or
release qualification follows from this readback.
