"""Fake-tree tests for build_android_sample_apks.py.

The SDK, JDK, NDK and Kotlin trees are fakes whose tools are small Python
scripts with the real command-line shapes. No Android tool, device or network
is used.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
import zipfile

import build_android_sample_apks as b

REPO = Path(__file__).resolve().parents[2]

FAKE = r'''
import hashlib, os, re, shutil, sys, zipfile
from pathlib import Path
tool = os.path.basename(sys.argv[0]); args = sys.argv[1:]
def mode():
    return MODE.read_text().split() if MODE.exists() else []
def after(flag): return args[args.index(flag) + 1]
def sha(*paths):
    h = hashlib.sha256()
    for p in paths: h.update(Path(p).read_bytes())
    return h.hexdigest()
if tool == 'java':
    if 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler' in args:
        out = Path(after('-d')); out.mkdir(parents=True, exist_ok=True)
        for a in args:
            if a.endswith('.kt'): (out / (Path(a).stem + '.class')).write_text('kotlin ' + sha(a))
    else:
        print(args[-1] + ' PASS')
elif tool == 'javac':
    out = Path(after('-d')); out.mkdir(parents=True, exist_ok=True)
    for a in args:
        if a.endswith('.java'): (out / (Path(a).stem + '.class')).write_text('java ' + sha(a))
elif tool == 'd8':
    out = Path(after('--output'))
    inputs = args[args.index('--output') + 2:]
    if 'mutate-input' in mode():
        with open(after('--lib'), 'ab') as f: f.write(b'changed')
    if 'huge' in mode() and not any('kotlin' in a for a in inputs):
        (out / 'classes.dex').write_bytes(os.urandom(1200 * 1024))
    else:
        (out / 'classes.dex').write_text('dex ' + sha(*inputs))
elif tool == 'clang':
    if 'clang-fails' in mode():
        sys.stderr.write('clang: error: fake failure\n'); sys.exit(1)
    target = [a for a in args if a.startswith('--target=')][0]
    arch = target.split('=')[1].split('-')[0]
    bits, machine = {'x86_64': (2, 62), 'aarch64': (2, 183), 'armv7a': (1, 40)}[arch]
    if 'wrong-machine' in mode(): machine = 183 if arch == 'x86_64' else 62
    if 'wrong-class' in mode(): bits = 3 - bits
    header = bytearray(64 if bits == 2 else 52)
    header[:7] = b'\x7fELF' + bytes([bits, 1, 1])
    header[16:24] = bytes([3, 0, machine, 0, 1, 0, 0, 0])
    Path(after('-o')).write_bytes(header + sha(args[-1]).encode())
    if 'source-drift' in mode():
        with open(args[-1], 'a') as f: f.write('// changed after compilation')
elif tool == 'llvm-strip':
    pass
elif tool == 'aapt2':
    if args[0] == 'link':
        manifest = Path(after('--manifest')).read_bytes()
        with zipfile.ZipFile(after('-o'), 'w') as z:
            z.writestr('AndroidManifest.xml', manifest, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr('resources.arsc', b'arsc', compress_type=zipfile.ZIP_STORED)
    else:
        with zipfile.ZipFile(args[-1]) as z:
            manifest = z.read('AndroidManifest.xml').decode(); names = z.namelist()
        package = re.search(r'package="([^"]+)"', manifest).group(1)
        if 'wrong-package' in mode(): package = 'com.example.other'
        if args[1] == 'permissions':
            print("package: " + package)
            if 'permission' in mode(): print("uses-permission: name='android.permission.INTERNET'")
        else:
            print("package: name='%s' versionCode='1'" % package)
            print("launchable-activity: name='%s.MainActivity'" % package)
            if 'debuggable' in mode(): print('application-debuggable')
            abis = sorted({n.split('/')[1] for n in names if n.startswith('lib/')})
            if 'extra-abi' in mode(): abis.append('x86_64')
            if abis: print('native-code: ' + ' '.join("'%s'" % a for a in abis))
elif tool == 'zipalign':
    shutil.copyfile(args[-2], args[-1])
elif tool == 'keytool':
    Path(after('-keystore')).write_bytes(os.urandom(64))
elif tool == 'apksigner':
    if args[0] == 'sign':
        with zipfile.ZipFile(args[-1]) as src, zipfile.ZipFile(after('--out'), 'w') as dst:
            for i in src.infolist():
                data = src.read(i)
                if (('changed-lib' in mode() and i.filename.startswith('lib/')) or
                    ('changed-dex' in mode() and i.filename == 'classes.dex')):
                    data = data[:-1] + bytes([data[-1] ^ 1])
                dst.writestr(i, data)
            dst.writestr('META-INF/FAKE.SIG', os.urandom(32))
    else:
        print('Verifies')
        print('Verified using v2 scheme (APK Signature Scheme v2): ' + ('false' if 'no-v2' in mode() else 'true'))
'''


def tool(path, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('#!' + sys.executable + '\nfrom pathlib import Path\nMODE = Path(%r)\n' % str(mode) + FAKE)
    path.chmod(0o755)


def fake_tree(base):
    sdk, jdk, ndk, kotlinc = base / 'sdk', base / 'jdk', base / 'ndk', base / 'kotlinc'
    tools = sdk / 'build-tools' / b.BUILD_TOOLS
    mode = sdk / 'fake-mode'
    for name in ('aapt2', 'd8', 'zipalign', 'apksigner'):
        tool(tools / name, mode)
    for name in ('java', 'javac', 'keytool'):
        tool(jdk / 'bin' / name, mode)
    llvm = ndk / 'toolchains/llvm/prebuilt/linux-x86_64'
    for name in ('clang', 'llvm-strip'):
        tool(llvm / 'bin' / name, mode)
    files = {sdk / 'platforms' / b.PLATFORM / 'android.jar': 'platform', tools / 'lib/d8.jar': 'd8',
             tools / 'lib/apksigner.jar': 'apksigner', tools / 'source.properties': 'Pkg.Revision=%s\n' % b.BUILD_TOOLS,
             jdk / 'lib/modules': 'modules', jdk / 'release': 'JAVA_VERSION="17"',
             ndk / 'source.properties': 'Pkg.Desc = Android NDK\nPkg.Revision = %s\n' % b.NDK_REVISION,
             llvm / 'sysroot/usr/include/jni.h': '/* jni */', kotlinc / 'lib/kotlin-compiler.jar': 'kotlinc',
             kotlinc / 'lib/kotlin-stdlib.jar': 'stdlib', kotlinc / 'build.txt': b.KOTLIN_VERSION}
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    root = base / 'repo'
    for fixture in b.FIXTURES.values():
        shutil.copytree(REPO / fixture['source'], root / fixture['source'])
    return root, sdk, jdk, ndk, kotlinc


class SampleBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root, self.sdk, self.jdk, self.ndk, self.kotlinc = fake_tree(self.base)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, name='out', names=None):
        return b.build(self.root, self.sdk, self.jdk, self.ndk, self.kotlinc, self.base / name, names)

    def mode(self, *words):
        (self.sdk / 'fake-mode').write_text(' '.join(words))

    def test_builds_the_three_fixtures_with_receipts(self):
        index = self.build()
        out = self.base / 'out'
        self.assertEqual(sorted(index['apks']), ['arm-only', 'jni-durable', 'kotlin-durable'])
        self.assertIn('owner decision', index['status'])
        expected = {'arm-only.apk', 'arm-only.build-receipt.json', 'jni-durable.apk', 'jni-durable.build-receipt.json',
                    'kotlin-durable.apk', 'kotlin-durable.build-receipt.json', 'sample-set.json'}
        # No scratch, signing key or tool output survives the build.
        self.assertEqual({p.name for p in out.iterdir()}, expected)
        for p in out.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600, p.name)
        libs = {}
        for name, spec in b.FIXTURES.items():
            receipt = json.loads((out / (name + '.build-receipt.json')).read_text())
            apk = out / (name + '.apk')
            self.assertEqual(receipt['apk_sha256'], b.digest(apk))
            self.assertEqual(receipt['package'], spec['package'])
            self.assertEqual(receipt['kind'], spec['kind'])
            self.assertEqual(receipt['native_abis'], list(spec['abis']))
            self.assertEqual(receipt['builder_sha256'], b.digest(Path(b.__file__)))
            self.assertEqual(receipt['ndk_revision'], b.NDK_REVISION)
            self.assertEqual(index['apks'][name]['payload_sha256'], receipt['payload_sha256'])
            self.assertIn('AndroidManifest.xml', receipt['source_sha256'])
            self.assertTrue(all(not k.startswith('/') for k in receipt['source_sha256']))
            self.assertIn(str(self.ndk.resolve() / 'source.properties'), receipt['runtime_inputs_sha256'])
            with zipfile.ZipFile(apk) as z:
                names = z.namelist()
                infos = z.infolist()
                self.assertEqual(receipt['native_libs_sha256'],
                                 {n: hashlib.sha256(z.read(n)).hexdigest() for n in names if n.startswith('lib/')})
            self.assertEqual(names[0], 'AndroidManifest.xml')
            self.assertTrue(all(i.date_time == b.FIXED_TIME for i in infos if not i.filename.startswith('META-INF/')))
            libs[name] = sorted(n for n in names if n.startswith('lib/'))
            self.assertEqual(sorted(receipt['native_libs_sha256']), libs[name])
        self.assertEqual(libs['arm-only'], ['lib/arm64-v8a/libarmonly.so', 'lib/armeabi-v7a/libarmonly.so'])
        self.assertEqual(libs['jni-durable'], ['lib/x86_64/libjnidurable.so'])
        self.assertEqual(libs['kotlin-durable'], [])
        kotlin = json.loads((out / 'kotlin-durable.build-receipt.json').read_text())
        self.assertEqual(kotlin['test_output'], 'DurableRecordTestKt PASS\n')
        arm = json.loads((out / 'arm-only.build-receipt.json').read_text())
        self.assertIn('no JVM-testable logic', arm['test_output'])

    def test_payload_is_reproducible_and_signing_is_per_build(self):
        first, second = self.build('one'), self.build('two')
        for name in b.FIXTURES:
            self.assertEqual(first['apks'][name]['payload_sha256'], second['apks'][name]['payload_sha256'], name)
            self.assertNotEqual(first['apks'][name]['apk_sha256'], second['apks'][name]['apk_sha256'], name)

    def test_payload_follows_fixture_source(self):
        first = self.build('one')
        c = self.root / 'fixtures/android-jni-durable/jni/durable.c'
        c.write_text(c.read_text() + '\n/* changed */\n')
        second = self.build('two')
        self.assertNotEqual(first['apks']['jni-durable']['payload_sha256'], second['apks']['jni-durable']['payload_sha256'])
        self.assertEqual(first['apks']['kotlin-durable']['payload_sha256'], second['apks']['kotlin-durable']['payload_sha256'])

    def test_only_builds_the_named_fixture(self):
        index = self.build(names=['arm-only'])
        self.assertEqual(list(index['apks']), ['arm-only'])
        for bad in ([], ['arm-only', 'arm-only'], ['x86-only']):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'fixture name'):
                self.build('bad-' + str(len(bad)), bad)

    def test_output_must_be_fresh(self):
        (self.base / 'out').mkdir()
        with self.assertRaisesRegex(ValueError, 'fresh'):
            self.build()

    def test_missing_or_mismatched_pins_refuse_before_output(self):
        cases = {
            'tool': (lambda: (self.ndk / 'toolchains/llvm/prebuilt/linux-x86_64/bin/clang').unlink(), 'missing offline input'),
            'exec': (lambda: (self.sdk / 'build-tools' / b.BUILD_TOOLS / 'd8').chmod(0o644), 'not executable'),
            'ndk': (lambda: (self.ndk / 'source.properties').write_text('Pkg.Revision = 26.1.10909125\n'), 'NDK revision'),
            'tools': (lambda: (self.sdk / 'build-tools' / b.BUILD_TOOLS / 'source.properties').write_text('Pkg.Revision=34.0.0\n'), 'build-tools revision'),
            'kotlin': (lambda: (self.kotlinc / 'build.txt').write_text('1.9.24'), 'Kotlin compiler'),
            'platform': (lambda: (self.sdk / 'platforms' / b.PLATFORM / 'android.jar').unlink(), 'missing offline input'),
        }
        for name, (breakit, message) in cases.items():
            with self.subTest(name=name):
                self.tearDown()
                self.setUp()
                breakit()
                with self.assertRaisesRegex(ValueError, message):
                    self.build()
                self.assertFalse((self.base / 'out').exists())

    def test_fixture_layout_is_checked(self):
        shutil.rmtree(self.root / 'fixtures/android-arm-only/jni')
        with self.assertRaisesRegex(ValueError, 'arm-only: unexpected fixture source layout'):
            self.build(names=['arm-only'])
        (self.root / 'fixtures/android-kotlin-durable/jni').mkdir()
        with self.assertRaisesRegex(ValueError, 'kotlin-durable: unexpected fixture source layout'):
            self.build('k', names=['kotlin-durable'])

    def test_unsafe_or_unexpected_outputs_fail_closed(self):
        cases = {'wrong-package': 'unexpected APK identity', 'debuggable': 'must not be debuggable',
                 'permission': 'unexpected APK permission', 'extra-abi': 'native-code ABIs differ',
                 'no-v2': 'verified v2 signature', 'huge': 'exceeds', 'mutate-input': 'build input changed',
                 'clang-fails': 'offline build step failed: clang'}
        for i, (word, message) in enumerate(cases.items()):
            with self.subTest(mode=word):
                self.mode(word)
                names = ['jni-durable'] if word in ('huge', 'clang-fails') else ['arm-only']
                out = self.base / ('fail-%d' % i)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.build(out.name, names)
                self.assertTrue((out / 'FAILED').exists())
                self.assertFalse(any(p.suffix == '.json' for p in out.iterdir()))
                (self.sdk / 'fake-mode').unlink()
                if word == 'mutate-input':
                    (self.sdk / 'platforms' / b.PLATFORM / 'android.jar').write_text('platform')

    def test_native_build_checks_architecture_and_source(self):
        for name, mode, reason in [('jni-durable', 'wrong-machine', 'ELF'),
                                   ('arm-only', 'wrong-machine', 'ELF'),
                                   ('jni-durable', 'wrong-class', 'ELF'),
                                   ('jni-durable', 'source-drift', 'fixture input changed')]:
            with self.subTest(fixture=name, mode=mode):
                self.mode(mode)
                out = self.base / (name + '-' + mode)
                with self.assertRaisesRegex(RuntimeError, reason):
                    self.build(out.name, [name])
                self.assertTrue((out / 'FAILED').exists())
                self.assertFalse(list(out.glob('*.json')))

    def test_signed_apk_must_preserve_compiled_code(self):
        for name, mode in [('kotlin-durable', 'changed-dex'), ('jni-durable', 'changed-lib'),
                           ('arm-only', 'changed-lib')]:
            with self.subTest(fixture=name):
                self.mode(mode)
                out = self.base / name
                with self.assertRaisesRegex(RuntimeError, 'packaged code differs'):
                    self.build(name, [name])
                self.assertTrue((out / 'FAILED').exists())
                self.assertFalse(list(out.glob('*.json')))

    def test_deterministic_zip_orders_entries_and_refuses_duplicates(self):
        linked = self.base / 'linked.apk'
        with zipfile.ZipFile(linked, 'w') as z:
            z.writestr('resources.arsc', b'arsc', compress_type=zipfile.ZIP_STORED)
            z.writestr('AndroidManifest.xml', b'manifest', compress_type=zipfile.ZIP_DEFLATED)
        dex, lib = self.base / 'classes.dex', self.base / 'libx.so'
        dex.write_bytes(b'dex')
        lib.write_bytes(b'elf')
        targets = []
        for n in ('a.apk', 'b.apk'):
            b.deterministic_zip(linked, {'classes.dex': dex}, {'lib/x86_64/libx.so': lib}, self.base / n)
            targets.append(hashlib.sha256((self.base / n).read_bytes()).hexdigest())
        self.assertEqual(targets[0], targets[1])
        with zipfile.ZipFile(self.base / 'a.apk') as z:
            self.assertEqual(z.namelist(), ['AndroidManifest.xml', 'classes.dex', 'lib/x86_64/libx.so', 'resources.arsc'])
            self.assertEqual(z.getinfo('resources.arsc').compress_type, zipfile.ZIP_STORED)
            self.assertEqual(z.getinfo('classes.dex').compress_type, zipfile.ZIP_DEFLATED)
        with self.assertRaisesRegex(RuntimeError, 'duplicate APK entry'):
            b.deterministic_zip(linked, {'resources.arsc': dex}, {}, self.base / 'c.apk')

    def test_badging_native_code(self):
        self.assertEqual(b.badging_native_code("package: name='x'\nnative-code: 'x86_64'\n"), ['x86_64'])
        self.assertEqual(b.badging_native_code("native-code: 'armeabi-v7a' 'arm64-v8a'"), ['arm64-v8a', 'armeabi-v7a'])
        self.assertEqual(b.badging_native_code("package: name='x'"), [])


class FixtureSources(unittest.TestCase):
    """Source-level properties the driver and the limitations rely on."""

    def test_arm_only_has_no_x86_target_and_durable_fixtures_share_golden_checks(self):
        self.assertEqual(b.FIXTURES['arm-only']['abis'], ('arm64-v8a', 'armeabi-v7a'))
        self.assertEqual(b.FIXTURES['jni-durable']['abis'], ('x86_64',))
        self.assertTrue(all('x86' not in b.TARGETS[a] for a in b.FIXTURES['arm-only']['abis']))

        def fnv(data):
            h = 0x811c9dc5
            for x in data:
                h = ((h ^ x) * 0x01000193) & 0xffffffff
            return h
        kotlin = (REPO / 'fixtures/android-kotlin-durable/tests/DurableRecordTest.kt').read_text()
        jni = (REPO / 'fixtures/android-jni-durable/tests/DurableModelProbe.java').read_text()
        for pkg, text, needles in (('com.agentscloud.kotlindurable', kotlin, ('GOLDEN_CHECK_1 = %d', 'GOLDEN_CHECK_2 = %d')),
                                   ('com.agentscloud.jnidurable', jni, ('== %d, "golden check 1"', '== %d, "golden check 2"'))):
            for generation, needle in zip((1, 2), needles):
                value = fnv(('AC_DURABLE_V1 %s %d\n' % (pkg, generation)).encode()) & 0xff
                self.assertIn(needle % value, text, pkg)

    def test_manifests_request_nothing(self):
        for spec in b.FIXTURES.values():
            manifest = (REPO / spec['source'] / 'AndroidManifest.xml').read_text()
            self.assertIn('package="%s"' % spec['package'], manifest)
            self.assertIn('android:debuggable="false"', manifest)
            self.assertIn('android:allowBackup="false"', manifest)
            self.assertNotIn('uses-permission', manifest)
            self.assertNotIn('<service', manifest)


if __name__ == '__main__':
    unittest.main()
