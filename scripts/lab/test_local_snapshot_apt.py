#!/usr/bin/env python3
"""Actual isolated Linux APT fixture; test key/pins never modify production source."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).parent))
import verified_snapshot_cache as verifier


def run(args, **kwargs):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, **kwargs)
    if result.returncode:
        raise RuntimeError(result.stdout.decode() + result.stderr.decode())
    return result.stdout


def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    assert os.getuid()==0 and sys.platform=='linux'
    assert {p.name for p in Path('/sys/class/net').iterdir()} == {'lo'}, 'fixture requires network isolation'
    with tempfile.TemporaryDirectory(prefix='snapshot-apt-',dir='/root') as temporary:
        root=Path(temporary);os.chmod(root,0o755)
        home=root/'gnupg';home.mkdir(mode=0o700)
        gpg=['gpg','--homedir',str(home),'--batch','--pinentry-mode','loopback','--passphrase','']
        run(gpg+['--quick-generate-key','Isolated APT fixture <fixture@invalid.test>','rsa2048','sign','0'])
        fingerprint=[l.split(':')[9] for l in run(gpg+['--with-colons','--list-keys']).decode().splitlines() if l.startswith('fpr:')][0]
        key=root/'fixture.gpg';key.write_bytes(run(gpg+['--export']));key.chmod(0o644)
        package=root/'package';(package/'DEBIAN').mkdir(parents=True)
        (package/'DEBIAN/control').write_text('Package: ac-offline-snapshot-fixture\nVersion: 1:1\nArchitecture: all\nMaintainer: Fixture <fixture@invalid.test>\nDescription: isolated APT fixture\n')
        deb=root/'ac-offline-snapshot-fixture_1%3a1_all.deb';run(['dpkg-deb','--build',str(package),str(deb)])
        stanza='Package: ac-offline-snapshot-fixture\nVersion: 1:1\nArchitecture: all\nFilename: pool/fixture.deb\nSize: '+str(deb.stat().st_size)+'\nSHA256: '+digest(deb)+'\nDescription: isolated fixture\n\n'
        cache=root/'cache';cache.mkdir(mode=0o700);files={}
        for suite in verifier.SUITES:
            rows=[]
            for component in verifier.COMPONENTS:
                f=cache/(suite+'.'+component+'.Packages');f.write_text(stanza);f.chmod(0o400)
                files[f.name]={'sha256':digest(f),'bytes':f.stat().st_size}
                rows.append(' '+digest(f)+' '+str(f.stat().st_size)+' '+component+'/binary-amd64/Packages')
                # Advertise an unavailable compressed alternative: selected plain index must work.
                rows.append(' '+'a'*64+' 42 '+component+'/binary-amd64/Packages.xz')
            release=root/('Release-'+suite)
            release.write_text('Origin: Ubuntu\nLabel: Ubuntu\nSuite: '+suite+'\nCodename: noble\nDate: Sat, 01 Nov 2025 00:00:00 UTC\nArchitectures: amd64\nComponents: main universe\nSHA256:\n'+'\n'.join(rows)+'\n')
            output=cache/(suite+'.InRelease');run(gpg+['--digest-algo','SHA512','--clearsign','--output',str(output),str(release)]);output.chmod(0o400)
            files[output.name]={'sha256':digest(output),'bytes':output.stat().st_size}
        pins={'version':1,'snapshot':'20261111T000000Z','files':files}
        (cache/'manifest.json').write_text(json.dumps(pins));(cache/'manifest.json').chmod(0o400)
        (root/'linux_snapshot_pins.json').write_text(json.dumps(pins))
        # Explicit dependency injection for a synthetic signing fixture only.
        verifier.__file__=str(root/'fixture-verifier.py');verifier.KEYRING_SHA256=digest(key);verifier.SIGNER=fingerprint
        original_signer=verifier.SIGNER;verifier.SIGNER='0'*40
        try:
            verifier.verify_signature(cache/'noble.InRelease',key)
            raise AssertionError('wrong signer accepted')
        except ValueError:pass
        finally:verifier.SIGNER=original_signer
        altered=root/'altered.InRelease';altered.write_bytes((cache/'noble.InRelease').read_bytes().replace(b'Suite: noble',b'Suite: wrong',1))
        try:
            verifier.verify_signature(altered,key)
            raise AssertionError('tampered signature accepted')
        except ValueError:pass
        repo=root/'repository';proof=verifier.prepare(cache,repo,key)
        config=root/'apt.conf';config.write_text('Acquire::Languages "none";\nAcquire::By-Hash "false";\nAcquire::IndexTargets::deb::Packages::CompressionTypes "uncompressed"; Acquire::IndexTargets::deb::Packages::KeepCompressed "false";\n')
        sources=root/'sources';sources.write_text('Types: deb\nURIs: file:'+str(repo)+'\nSuites: noble noble-updates noble-security\nComponents: main universe\nArchitectures: amd64\nSigned-By: '+str(key)+'\nCheck-Valid-Until: no\n')
        sources.rename(root/'sources.sources');sources=root/'sources.sources'
        lists=root/'lists';lists.mkdir();archives=root/'archives';archives.mkdir()
        dpkgstate=root/'dpkg';dpkgstate.mkdir();(dpkgstate/'status').touch()
        apt=['apt-get','-o','APT::Architecture=amd64','-c',str(config),'-o','Dir::Etc::sourcelist='+str(sources),'-o','Dir::Etc::sourceparts=-','-o','Dir::State::status='+str(dpkgstate/'status'),'-o','DPkg::Options::=--admindir='+str(dpkgstate),'-o','Dir::State::lists='+str(lists),'-o','Dir::Cache::archives='+str(archives),'-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false','-o','APT::Update::Error-Mode=any']
        run(apt+['update'])
        assert len(list(lists.glob('*_InRelease')))==3
        assert len(list(lists.glob('*_Packages')))==6
        # --no-download must refuse absent archive despite complete signed metadata.
        missing=subprocess.run(apt+['--no-download','install','-y','ac-offline-snapshot-fixture=1:1'],capture_output=True,timeout=30)
        assert missing.returncode!=0
        shutil.copyfile(deb,archives/deb.name)
        run(apt+['--no-download','install','-y','ac-offline-snapshot-fixture=1:1'])
        installed=run(['dpkg-query','--admindir='+str(dpkgstate),'-W','-f=${Version}','ac-offline-snapshot-fixture']).decode();assert installed=='1:1'
        # APT must independently refuse modified signed index bytes.
        for path in repo.glob('dists/*/*/binary-amd64/Packages'):path.write_text(stanza+'tamper\n')
        shutil.rmtree(lists);lists.mkdir()
        tamper=subprocess.run(apt+['update'],capture_output=True,timeout=30);assert tamper.returncode!=0
        print(json.dumps({'actual_apt_signed_file_update':True,'actual_no_download_install':True,'installed_version':installed,'missing_archive_refused':True,'tampered_index_refused_by_apt':True,'tampered_signature_refused':True,'wrong_signer_refused':True,'three_InRelease_six_plain_Packages':True,'test_only_key_and_pins':True,'network_disabled_by_container':True}))


if __name__=='__main__':main()
