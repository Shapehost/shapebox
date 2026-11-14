#!/usr/bin/env python3
"""Bounded allocation prerequisite probe inside the nominated isolated VM only."""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import tempfile


def main():
    if os.geteuid()!=0 or platform.node()!='agents-cloud-m0-01' or Path('/sys/class/dmi/id/product_uuid').read_text().strip()!='7d884427-4524-4109-a73b-fc847229a72d':
        raise RuntimeError('Probe requires the exact isolated lab VM')
    base=Path('/var/lib/agents-cloud/runs')
    filesystem=subprocess.check_output(['findmnt','-n','-o','FSTYPE','--target',str(base)],text=True).strip()
    if filesystem!='xfs':raise RuntimeError('Expected qualified lab XFS target')
    caps=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    cap_eff=int(caps['CapEff'].strip(),16)
    if not cap_eff & (1<<2):raise RuntimeError('CAP_DAC_READ_SEARCH unavailable')
    directory=Path(tempfile.mkdtemp(prefix='allocation-probe-',dir=base))
    jail=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    fd=None;linked=False;removed=False
    try:
        fd=os.open('.',os.O_TMPFILE|os.O_RDWR|os.O_CLOEXEC,0o600,dir_fd=jail)
        os.ftruncate(fd,1<<20);os.fchown(fd,200999,200999)
        payload=b'agents-cloud-allocation-probe\n';os.pwrite(fd,payload,0);os.fsync(fd)
        before=os.fstat(fd)
        if before.st_nlink!=0 or os.listdir(directory):raise RuntimeError('Unnamed allocation became visible')
        libc=ctypes.CDLL(None,use_errno=True)
        libc.linkat.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_int]
        libc.linkat.restype=ctypes.c_int
        if libc.linkat(fd,b'',jail,b'probe.ext4',0x1000)!=0:raise OSError(ctypes.get_errno(),'linkat AT_EMPTY_PATH failed')
        linked=True;os.fsync(jail)
        if libc.linkat(fd,b'',jail,b'probe.ext4',0x1000)!=-1 or ctypes.get_errno()!=errno.EEXIST:
            raise RuntimeError('Existing allocation name was not rejected')
        named=os.open('probe.ext4',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=jail)
        try:
            after=os.fstat(named)
            attrs=('st_dev','st_ino','st_size','st_uid','st_gid')
            if any(getattr(before,k)!=getattr(after,k) for k in attrs) or after.st_nlink!=1 or stat.S_IMODE(after.st_mode)!=0o600 or os.pread(named,len(payload),0)!=payload:
                raise RuntimeError('Linked allocation identity/content differs')
        finally:os.close(named)
        os.unlink('probe.ext4',dir_fd=jail);removed=True;os.fsync(jail)
        if os.fstat(fd).st_nlink!=0 or os.listdir(directory):raise RuntimeError('Allocation cleanup incomplete')
        print(json.dumps({'passed':True,'scope':'isolated_vm_root_filesystem_probe','filesystem':filesystem,'kernel':platform.release(),'cap_dac_read_search':True,'cap_eff':caps['CapEff'].strip(),'cap_bnd':caps['CapBnd'].strip(),'mount_namespace':os.readlink('/proc/self/ns/mnt'),'existing_name_rejected':True,'unnamed_before_link':True,'exact_inode_after_link':True,'file_and_directory_fsync':True,'cleanup_verified':True,'probe_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}))
    finally:
        if fd is not None:os.close(fd)
        os.close(jail)
        # Retain unexpected materialized state for inspection instead of deleting it.
        if not linked or removed:
            directory.rmdir()

if __name__=='__main__':main()
