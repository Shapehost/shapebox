#!/usr/bin/env python3
"""Deterministic uncompressed newc initramfs; no host mounts or package execution.
Input must be an independently built static Linux amd64 guest-bootstrap binary.
Output is a new file only. The caller pins its digest in the qualified profile.
"""
import argparse, hashlib, json, os, stat, struct
from pathlib import Path
MAX_BINARY = 64 * 1024 * 1024

def archive(binary):
    if len(binary)<64 or not binary.startswith(b'\x7fELF') or binary[4:6] != b'\x02\x01' or struct.unpack_from('<H', binary, 18)[0] != 62:
        raise ValueError('expected Linux amd64 ELF')
    offset=struct.unpack_from('<Q',binary,32)[0]; size,count=struct.unpack_from('<HH',binary,54)
    if size < 56 or count > 128 or offset+size*count > len(binary):
        raise ValueError('invalid ELF headers')
    for i in range(count):
        if struct.unpack_from('<I',binary,offset+i*size)[0] == 3:
            raise ValueError('dynamic interpreter is forbidden')
    out=bytearray()
    entries=[('dev',stat.S_IFDIR|0o755,b''),('proc',stat.S_IFDIR|0o755,b''),('newroot',stat.S_IFDIR|0o755,b''),('init',stat.S_IFREG|0o755,binary),('TRAILER!!!',0,b'')]
    for inode,(name,mode,data) in enumerate(entries,1):
        name=name.encode()+b'\0'
        fields=(inode,mode,0,0,2 if stat.S_ISDIR(mode) else 1,0,len(data),0,0,0,0,len(name),0)
        out.extend(b'070701'+b''.join(f'{v:08x}'.encode() for v in fields));out.extend(name)
        out.extend(b'\0'*(-len(out)%4));out.extend(data);out.extend(b'\0'*(-len(out)%4))
    out.extend(b'\0'*(-len(out)%512));return bytes(out)

def main():
    p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('output');a=p.parse_args()
    fd=os.open(a.binary,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 64<=st.st_size<=MAX_BINARY:raise ValueError('unsafe binary')
        binary=f.read(MAX_BINARY+1)
        if len(binary)!=st.st_size:raise ValueError('binary changed')
    result=archive(binary)
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(result);f.flush();os.fsync(f.fileno())
    d=os.open(str(Path(a.output).resolve().parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
    print(json.dumps({'version':1,'format':'newc','bootstrap_sha256':hashlib.sha256(binary).hexdigest(),'initrd_sha256':hashlib.sha256(result).hexdigest(),'bytes':len(result)},sort_keys=True))
if __name__=='__main__':main()
