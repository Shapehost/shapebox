#!/usr/bin/env python3
"""Offline, source-owned test APK build; never installs or contacts a device."""
import argparse
import hashlib
import json
import os
import resource
import signal
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile


def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def build(source,sdk,jdk,out):
    source=source.resolve();sdk=sdk.resolve();jdk=jdk.resolve();out=out.absolute()
    if out.exists():raise ValueError('output must be fresh')
    tools=sdk/'build-tools/34.0.0';platform=sdk/'platforms/android-34/android.jar'
    inputs=[source/'AndroidManifest.xml',*sorted((source/'res').rglob('*.xml')),*sorted((source/'src').rglob('*.java')),source/'tests/ProtocolTest.java',platform,tools/'lib/d8.jar',tools/'lib/apksigner.jar',jdk/'lib/modules',jdk/'release']
    binaries=[tools/n for n in ('aapt2','d8','zipalign','apksigner')]+[jdk/'bin'/n for n in ('java','javac','keytool')]
    for p in inputs+binaries:
        if not p.is_file():raise ValueError('missing offline input '+str(p))
    pins={str(p):digest(p) for p in inputs+binaries+[Path(__file__).resolve()]}
    out.mkdir(mode=0o700,parents=False)
    env=dict(os.environ,JAVA_HOME=str(jdk),PATH=str(jdk/'bin')+os.pathsep+os.environ.get('PATH',''), JAVA_TOOL_OPTIONS="-Xmx512m")
    def run(*argv):
        def bounds():resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))
        with open(out/'.tool-stdout','w+b') as stdout, open(out/'.tool-stderr','w+b') as stderr:
            process=subprocess.Popen([str(a) for a in argv],env=env,stdout=stdout,stderr=stderr,preexec_fn=bounds,start_new_session=True)
            try: process.wait(timeout=90)
            except BaseException:
                try: os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                process.wait();raise
            done=process
            stdout.seek(0);stderr.seek(0);output=stdout.read(1024*1024+1);error=stderr.read(1024*1024+1)
        if len(output)>1024*1024 or len(error)>1024*1024:raise RuntimeError('tool output exceeded bound')
        if done.returncode:raise RuntimeError('offline build step failed: '+Path(str(argv[0])).name+'\n'+error.decode(errors='replace')[-4096:])
        return output.decode(errors='replace')
    try:
        with tempfile.TemporaryDirectory(prefix='.build-',dir=out) as scratch:
            work=Path(scratch);classes=work/'classes';classes.mkdir();tests=work/'tests';tests.mkdir();dex=work/'dex';dex.mkdir()
            run(jdk/'bin/javac','-source','8','-target','8','-bootclasspath',platform,'-d',classes,*sorted((source/'src').rglob('*.java')))
            run(jdk/'bin/javac','-d',tests,source/'src/com/agentscloud/textime/Protocol.java',source/'src/com/agentscloud/textime/Dispatch.java',source/'src/com/agentscloud/textime/Peer.java',source/'tests/ProtocolTest.java')
            test_output=run(jdk/'bin/java','-cp',tests,'ProtocolTest')
            run(tools/'d8','--min-api','26','--lib',platform,'--output',dex,*sorted(classes.rglob('*.class')))
            unsigned=work/'unsigned.apk'
            run(tools/'aapt2','compile','--dir',source/'res','-o',work/'resources.zip')
            run(tools/'aapt2','link','-o',unsigned,'--manifest',source/'AndroidManifest.xml','-I',platform,work/'resources.zip')
            with zipfile.ZipFile(unsigned,'a',compression=zipfile.ZIP_DEFLATED) as archive:archive.write(dex/'classes.dex','classes.dex')
            aligned=work/'aligned.apk';run(tools/'zipalign','-f','4',unsigned,aligned)
            # Disposable test signing identity; deleted with scratch, never published.
            key=work/'fixture.p12'
            run(jdk/'bin/keytool','-genkeypair','-keystore',key,'-storepass','android','-keypass','android','-alias','fixture','-dname','CN=Agents Cloud Test Fixture','-keyalg','RSA','-keysize','2048','-validity','3650','-noprompt')
            apk=out/'android-text-ime.apk'
            run(tools/'apksigner','sign','--ks',key,'--ks-key-alias','fixture','--ks-pass','pass:android','--key-pass','pass:android','--out',apk,aligned)
            certificate=run(tools/'apksigner','verify','--verbose','--print-certs',apk)
            permissions=run(tools/'aapt2','dump','permissions',apk)
            if 'uses-permission' in permissions:raise RuntimeError('unexpected APK permission')
            badging=run(tools/'aapt2','dump','badging',apk)
            if "package: name='com.agentscloud.textime'" not in badging or 'launchable-activity:' in badging:raise RuntimeError('unexpected APK identity')
            if 'application-debuggable' in badging:raise RuntimeError('probe APK must not be debuggable')
            if apk.stat().st_size>1024*1024:raise RuntimeError('APK exceeds 1MiB')
            apk.chmod(0o600)
            if any(digest(Path(path))!=pin for path,pin in pins.items()):raise RuntimeError('build input changed')
            receipt={'version':1,'scope':'Offline pinned managed IME candidate; no Android execution or installation',
                     'package':'com.agentscloud.textime','debuggable':False,'permissions':[],
                     'transport':'root-peer Unix socket; fixed app_process client; stdin UTF8',
                     'apk_sha256':digest(apk),'apk_bytes':apk.stat().st_size,
                     'source_sha256':{str(p.relative_to(source)):digest(p) for p in inputs if p.is_relative_to(source)},
                     'builder_sha256':digest(Path(__file__)), 'runtime_inputs_sha256':{str(p):digest(p) for p in inputs if not p.is_relative_to(source)}, 'platform_sha256':digest(platform),'tool_sha256':{str(p):digest(p) for p in binaries},
                     'test_output':test_output,'certificate_verification':certificate}
            (out/'build-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
            (out/'build-receipt.json').chmod(0o600)
            return receipt
    except BaseException:
        (out/'FAILED').write_text('Build failed; no installation attempted.\n')
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--sdk',type=Path,required=True);p.add_argument('--jdk',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    source=Path(__file__).resolve().parents[2]/'fixtures/android-text-ime'
    receipt=build(source,a.sdk,a.jdk,a.output)
    print(json.dumps({'output':str(a.output),'apk_sha256':receipt['apk_sha256'],'apk_bytes':receipt['apk_bytes'],'installed':False}))

if __name__=='__main__':main()
