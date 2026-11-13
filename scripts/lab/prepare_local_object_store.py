#!/usr/bin/env python3
"""Explicit local lab-only fixture. Default prints a sanitized plan; --apply mutates."""
import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import stat
import time
import urllib.request
import urllib.error
import re
import subprocess

BASE=Path('/var/lib/agents-cloud')
IMAGE=BASE/'object-store.ext4'
MOUNT=BASE/'local-object-store'
BIND=Path('/var/lib/agents-cloud-local-store')
RECEIPT=BASE/'local-object-store-provision.json'
ENV=Path('/opt/agents-cloud-lab/secrets/local-object-store.env')
BIN=Path('/opt/agents-cloud-lab/toolchains/seaweedfs-4.53/weed')
SHA='fa936e61bfb11f33c1f823045c4007e7da4b8b38bb6adc3b970f132d832e805b'
UUID='7d884427-4524-4109-a73b-fc847229a72d'
SERVICE='agents-cloud-local-object-store.service'
SIZE=2*1024**3
USER='agents-cloud-store'
PORTS=(8333,18333,9333,19333,9340,19340,8888,18888,12535,22535)


def require(v,msg):
    if not v: raise RuntimeError(msg)


def run(*args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    require(p.returncode==0,'Command failed: '+args[0])
    return p.stdout.decode().strip()


def safe(path, directory=False):
    for p in (path,*path.parents):
        s=p.lstat()
        require(not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'Unsafe owned path')
    s=path.lstat()
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1,'Wrong path type')
    return s


def exclusive(path,data,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    d=os.open(path.parent,os.O_DIRECTORY);os.fsync(d);os.close(d)


def units(mountunit):
    mount=f'''[Unit]
Description=Owned bounded local object-store fixture disk
Before={SERVICE}
[Mount]
What={IMAGE}
Where={MOUNT}
Type=ext4
Options=loop,nodev,nosuid,noexec
[Install]
WantedBy=multi-user.target
'''
    service=f'''[Unit]
Description=Local lab SeaweedFS fixture only
Requires={mountunit}
After={mountunit}
[Service]
User={USER}
Group={USER}
WorkingDirectory={BIND}
EnvironmentFile={ENV}
Environment=HOME={BIND}
BindReadOnlyPaths={BIN}:/usr/local/bin/agents-cloud-local-store-weed
ExecStart=/usr/local/bin/agents-cloud-local-store-weed mini -dir={BIND} -ip=127.0.0.1 -ip.bind=127.0.0.1 -bucket=ac-snapshot-lab -webdav=false -admin.ui=false -admin.port=12535 -admin.port.grpc=22535 -admin.port.legacy=0 -metricsPort=0 -master.port=9333 -master.port.grpc=19333 -volume.port=9340 -volume.port.grpc=19340 -volume.port.public=0 -filer.port=8888 -filer.port.grpc=18888 -filer.port.public=0 -s3.port=8333 -s3.port.grpc=18333 -s3.port.https=0 -s3.port.iceberg=0 -s3.port.lance=0 -debug=false
Restart=no
CPUQuota=100%
MemoryMax=1G
TasksMax=256
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=no
TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,size=64M,mode=0700,uid=61003,gid=61003
TemporaryFileSystem=/var/tmp:rw,nosuid,nodev,noexec,size=64M,mode=0700,uid=61003,gid=61003
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
BindPaths={MOUNT}/data:{BIND}
ReadWritePaths={BIND}
IPAddressDeny=any
IPAddressAllow=localhost
UMask=0077
[Install]
WantedBy=multi-user.target
'''
    return mount,service


def verify_mount(expected_uuid):
    rows=json.loads(run('findmnt','-J','-M',str(MOUNT),'-o','SOURCE,FSTYPE,OPTIONS,UUID'))['filesystems']
    require(len(rows)==1,'Ambiguous fixture mount')
    row=rows[0]
    require(row['fstype']=='ext4' and row.get('uuid')==expected_uuid and {'nodev','nosuid','noexec'}<=set(row['options'].split(',')),'Wrong fixture filesystem/options')
    source=row['source']
    require(re.fullmatch(r'/dev/loop[0-9]+',source) is not None,'Fixture is not a loop device')
    devices=json.loads(run('losetup','--json','--list','--output','NAME,BACK-FILE',source))['loopdevices']
    require(len(devices)==1 and devices[0]['name']==source and devices[0]['back-file']==str(IMAGE),'Foreign loop backing file')
    fs=os.statvfs(MOUNT)
    require(0<fs.f_blocks*fs.f_frsize<=SIZE,'Unexpected fixture filesystem capacity')


def free_ports():
    held=[]
    try:
        for port in PORTS:
            sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM);held.append(sock)
            sock.bind(('127.0.0.1',port))
    finally:
        for sock in held:sock.close()


def verify_service():
    end=time.monotonic()+30
    while time.monotonic()<end:
        pid=run('systemctl','show',SERVICE,'--property=MainPID','--value')
        if pid.isdigit() and int(pid)>0:
            try: actual=os.stat('/proc/'+pid+'/exe')
            except FileNotFoundError:
                time.sleep(.25);continue
            expected=BIN.stat()
            if (actual.st_dev,actual.st_ino)!=(expected.st_dev,expected.st_ino):
                time.sleep(.25);continue
            mounts=[line.split() for line in Path('/proc/'+pid+'/mounts').read_text().splitlines()]
            for target in ('/tmp','/var/tmp'):
                match=[row for row in mounts if row[1]==target]
                if not (len(match)==1 and match[0][2]=='tmpfs' and {'nosuid','nodev','noexec','size=65536k'}<=set(match[0][3].split(','))):
                    run('systemctl','stop',SERVICE)
                    raise RuntimeError('Temporary filesystem limit differs; owned service stopped')
            rows=run('ss','-H','-ltnp').splitlines()
            owned=[r for r in rows if re.search(r'pid='+pid+r'[,)]',r)]
            confined=all(r.split()[3].rsplit(':',1)[0] in ('127.0.0.1','[::1]','::1') and int(r.split()[3].rsplit(':',1)[1]) in PORTS for r in owned)
            if not confined:
                run('systemctl','stop',SERVICE)
                raise RuntimeError('Unexpected fixture listener; owned service stopped')
            if any(r.split()[3]=='127.0.0.1:8333' for r in owned):
                try:
                    urllib.request.urlopen('http://127.0.0.1:8333/',timeout=2)
                except urllib.error.HTTPError as e:
                    if e.code==403:
                        require(run('systemctl','is-active',SERVICE)=='active','Fixture service exited')
                        return
                except (urllib.error.URLError,TimeoutError):pass
        time.sleep(.25)
    run('systemctl','stop',SERVICE)
    raise RuntimeError('Fixture listener/authentication startup not verified; owned service stopped')


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--apply',action='store_true');args=ap.parse_args()
    require(os.geteuid()==0 and socket.gethostname()=='agents-cloud-m0-01','Wrong lab host or user')
    require(Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==UUID,'Wrong lab VM identity')
    safe(BASE,True);safe(BIN)
    require(hashlib.sha256(BIN.read_bytes()).hexdigest()==SHA,'Binary digest mismatch')
    mount=json.loads(run('findmnt','-J','-M',str(BASE),'-o','SOURCE,FSTYPE,TARGET'))['filesystems']
    require(len(mount)==1 and mount[0]['source']=='/dev/vdb' and mount[0]['fstype']=='xfs','Wrong lab data mount')
    mountunit=run('systemd-escape','--path','--suffix=mount',str(MOUNT))
    mounttext,servicetext=units(mountunit)
    paths={Path('/etc/systemd/system')/mountunit:mounttext,Path('/etc/systemd/system')/SERVICE:servicetext}
    if RECEIPT.exists():
        safe(RECEIPT);require(RECEIPT.stat().st_size<=16384,'Oversized receipt')
        r=json.loads(RECEIPT.read_text());require(r.get('state')=='complete','Interrupted provisioning requires operator inspection')
        info=safe(IMAGE);require([info.st_dev,info.st_ino,info.st_size]==r['image_identity'] and info.st_size==SIZE,'Backing file identity differs')
        require(run('blkid','-s','UUID','-o','value',str(IMAGE))==r['filesystem_uuid'],'Filesystem UUID differs')
        account=pwd.getpwnam(USER)
        require(account.pw_uid==61003 and account.pw_gid==61003 and account.pw_shell=='/usr/sbin/nologin' and grp.getgrnam(USER).gr_gid==61003,'Account identity differs')
        safe(ENV);require(stat.S_IMODE(ENV.stat().st_mode)==0o600,'Secret permissions differ')
        for path,text in paths.items():safe(path);require(path.read_text()==text,'Unit differs')
        require(run('systemctl','is-active',SERVICE)=='active','Fixture service inactive; no automatic restart')
        verify_mount(r['filesystem_uuid']);verify_service()
        print(json.dumps({'state':'verified_existing','restarted':False,'endpoint':'http://127.0.0.1:8333','off_host':False}));return
    for p in (IMAGE,MOUNT,BIND,RECEIPT,ENV,*paths):require(not p.exists() and not p.is_symlink(),'Foreign or interrupted fixture path exists')
    for lookup,arg in ((pwd.getpwnam,USER),(pwd.getpwuid,61003),(grp.getgrnam,USER),(grp.getgrgid,61003)):
        try:lookup(arg)
        except KeyError:pass
        else:raise RuntimeError('Reserved account identity already used')
    for config in ('/etc/seaweedfs','/etc/filer.toml'):
        require(not Path(config).exists(),'External SeaweedFS configuration present')
    require(shutil.disk_usage(BASE).free>=4*1024**3,'At least4GiB free required')
    free_ports()
    plan={'state':'planned','image':str(IMAGE),'bytes':SIZE,'mount':str(MOUNT),'user':USER,'uid':61003,'endpoint':'http://127.0.0.1:8333','off_host':False,'units':{str(k):v for k,v in paths.items()}}
    if not args.apply:print(json.dumps(plan,indent=2));return
    # Permanent intent is deliberately retained on any interruption. Never
    # format/recreate an existing file or silently adopt partially owned state.
    exclusive(RECEIPT,json.dumps({'state':'intent','version':1}).encode())
    fd=os.open(IMAGE,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:os.posix_fallocate(f.fileno(),0,SIZE);f.flush();os.fsync(f.fileno())
    run('mkfs.ext4','-q','-F','-L','ac-s3-lab-v1',str(IMAGE))
    fsuuid=run('blkid','-s','UUID','-o','value',str(IMAGE))
    MOUNT.mkdir(mode=0o700)
    BIND.mkdir(mode=0o700)
    if not ENV.parent.exists():ENV.parent.mkdir(mode=0o700)
    safe(ENV.parent,True)
    exclusive(ENV,('AWS_ACCESS_KEY_ID='+secrets.token_hex(16)+'\nAWS_SECRET_ACCESS_KEY='+secrets.token_hex(32)+'\nS3_BUCKET=ac-snapshot-lab\n').encode())
    run('groupadd','--gid','61003',USER)
    run('useradd','--uid','61003','--gid','61003','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',USER)
    for path,text in paths.items():exclusive(path,text.encode(),0o644)
    run('systemctl','daemon-reload');run('systemctl','start',mountunit)
    require(run('findmnt','-n','-M',str(MOUNT),'-o','FSTYPE')=='ext4','Owned mount failed')
    verify_mount(fsuuid)
    data=MOUNT/'data';data.mkdir(mode=0o700);os.chown(data,61003,61003)
    run('systemctl','start',SERVICE)
    require(run('systemctl','is-active',SERVICE)=='active','Fixture did not become active')
    verify_service()
    info=IMAGE.stat();r={'version':1,'state':'complete','image_identity':[info.st_dev,info.st_ino,info.st_size],'filesystem_uuid':fsuuid,'binary_sha256':SHA}
    tmp=RECEIPT.with_suffix('.complete');exclusive(tmp,json.dumps(r).encode());os.replace(tmp,RECEIPT)
    d=os.open(BASE,os.O_DIRECTORY);os.fsync(d);os.close(d)
    print(json.dumps({'state':'prepared','endpoint':'http://127.0.0.1:8333','off_host':False,'credentials_printed':False}))


if __name__=='__main__':
    try:main()
    except Exception as e:
        # Do not emit subprocess stderr or credential-bearing data.
        raise SystemExit('Local storage preparation failed: '+str(e))
