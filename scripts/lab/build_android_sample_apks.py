#!/usr/bin/env python3
"""Offline, source-owned M6-04 sample APK set build; never installs or contacts a device.

Builds three fixtures with pinned, installed tools only (no downloads):

- kotlin-durable (fixtures/android-kotlin-durable): Kotlin app with durable app
  data in a file and SharedPreferences, shown as AC durable screen v1;
- jni-durable (fixtures/android-jni-durable): Java app whose durable record is
  written, read and checked by x86_64 native code (lib/x86_64 only);
- arm-only (fixtures/android-arm-only): negative case with native code for
  arm64-v8a and armeabi-v7a only, which an x86_64 runtime must refuse.

Every tool and input is hashed before and after the build. The unsigned,
aligned APK (the payload) is assembled deterministically, so two builds from
the same source and tools give the same payload_sha256. Each build signs with
a new disposable key, deleted with the scratch directory, so the signed
apk_sha256 differs per build: pin the exact signed APK of one build.
"""
import argparse
import hashlib
import json
import os
import resource
import signal
from pathlib import Path
import subprocess
import tempfile
import zipfile

BUILD_TOOLS = '37.0.0'
PLATFORM = 'android-34'
NDK_REVISION = '27.1.12297006'
KOTLIN_VERSION = '2.4.21'
MIN_API = '26'
FIXED_TIME = (1981, 1, 1, 1, 1, 2)
TARGETS = {'x86_64': 'x86_64-linux-android' + MIN_API, 'arm64-v8a': 'aarch64-linux-android' + MIN_API,
           'armeabi-v7a': 'armv7a-linux-androideabi' + MIN_API}
FIXTURES = {
    'kotlin-durable': {'source': 'fixtures/android-kotlin-durable', 'package': 'com.agentscloud.kotlindurable',
                       'language': 'kotlin', 'kind': 'durable', 'abis': (), 'library': None,
                       'tests': ('tests/DurableRecordTest.kt',), 'test_main': 'DurableRecordTestKt',
                       'test_sources': ('src/com/agentscloud/kotlindurable/DurableRecord.kt',), 'max_bytes': 4 << 20},
    'jni-durable': {'source': 'fixtures/android-jni-durable', 'package': 'com.agentscloud.jnidurable',
                    'language': 'java', 'kind': 'durable', 'abis': ('x86_64',), 'library': 'jnidurable',
                    'tests': ('tests/DurableModelProbe.java', 'tests/DurableModelTest.java'), 'test_main': 'DurableModelTest',
                    'test_sources': ('src/com/agentscloud/jnidurable/DurableModel.java',), 'max_bytes': 1 << 20},
    'arm-only': {'source': 'fixtures/android-arm-only', 'package': 'com.agentscloud.armonly',
                 'language': 'java', 'kind': 'abi_refused', 'abis': ('arm64-v8a', 'armeabi-v7a'), 'library': 'armonly',
                 'tests': (), 'test_main': None, 'test_sources': (), 'max_bytes': 1 << 20},
}


def stream_digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(block)
    return h.hexdigest()


def digest(path):
    with open(path, 'rb') as f:
        return stream_digest(f)


class Toolchain:
    """Pinned tool and runtime-input paths under the four install roots."""

    def __init__(self, sdk, jdk, ndk, kotlinc):
        self.sdk, self.jdk, self.ndk, self.kotlinc = (p.resolve() for p in (sdk, jdk, ndk, kotlinc))
        tools = self.sdk / 'build-tools' / BUILD_TOOLS
        llvm = self.ndk / 'toolchains/llvm/prebuilt/darwin-x86_64'
        if not llvm.is_dir():
            llvm = self.ndk / 'toolchains/llvm/prebuilt/linux-x86_64'
        self.platform = self.sdk / 'platforms' / PLATFORM / 'android.jar'
        self.aapt2, self.d8, self.zipalign, self.apksigner = (tools / n for n in ('aapt2', 'd8', 'zipalign', 'apksigner'))
        self.java, self.javac, self.keytool = (self.jdk / 'bin' / n for n in ('java', 'javac', 'keytool'))
        self.clang, self.strip, self.sysroot = llvm / 'bin/clang', llvm / 'bin/llvm-strip', llvm / 'sysroot'
        self.kotlin_compiler, self.kotlin_stdlib = self.kotlinc / 'lib/kotlin-compiler.jar', self.kotlinc / 'lib/kotlin-stdlib.jar'
        self.binaries = [self.aapt2, self.d8, self.zipalign, self.apksigner, self.java, self.javac, self.keytool, self.clang, self.strip]
        self.inputs = [self.platform, tools / 'lib/d8.jar', tools / 'lib/apksigner.jar', tools / 'source.properties',
                       self.jdk / 'lib/modules', self.jdk / 'release', self.ndk / 'source.properties',
                       self.sysroot / 'usr/include/jni.h', self.kotlin_compiler, self.kotlin_stdlib, self.kotlinc / 'build.txt']

    def check(self):
        for p in self.inputs + self.binaries:
            if not p.is_file():
                raise ValueError('missing offline input ' + str(p))
        for p in self.binaries:
            if not os.access(p, os.X_OK):
                raise ValueError('offline tool is not executable ' + str(p))
        revision = properties(self.ndk / 'source.properties').get('Pkg.Revision')
        if revision != NDK_REVISION:
            raise ValueError('NDK revision %r differs from pinned %s' % (revision, NDK_REVISION))
        tools = properties(self.sdk / 'build-tools' / BUILD_TOOLS / 'source.properties').get('Pkg.Revision')
        if tools != BUILD_TOOLS:
            raise ValueError('build-tools revision %r differs from pinned %s' % (tools, BUILD_TOOLS))
        kotlin = (self.kotlinc / 'build.txt').read_text().strip()
        if not kotlin.startswith(KOTLIN_VERSION):
            raise ValueError('Kotlin compiler %r differs from pinned %s' % (kotlin, KOTLIN_VERSION))


def properties(path):
    values = {}
    for line in path.read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip()
    return values


def runner(out, env):
    def run(*argv, timeout=90):
        def bounds():
            resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 ** 2, 64 * 1024 ** 2))
        with open(out / '.tool-stdout', 'w+b') as stdout, open(out / '.tool-stderr', 'w+b') as stderr:
            process = subprocess.Popen([str(a) for a in argv], env=env, stdout=stdout, stderr=stderr, preexec_fn=bounds,
                                       start_new_session=True)
            try:
                process.wait(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
            stdout.seek(0)
            stderr.seek(0)
            output = stdout.read(1024 * 1024 + 1)
            error = stderr.read(1024 * 1024 + 1)
        if len(output) > 1024 * 1024 or len(error) > 1024 * 1024:
            raise RuntimeError('tool output exceeded bound: ' + Path(str(argv[0])).name)
        if process.returncode:
            raise RuntimeError('offline build step failed: ' + Path(str(argv[0])).name + '\n' + error.decode(errors='replace')[-4096:])
        return output.decode(errors='replace')
    return run


def deterministic_zip(linked, dexes, libs, target):
    """Repack aapt2's output with dex and native libraries in a fixed order and
    with fixed timestamps; entry bytes and compression are unchanged."""
    entries = []
    with zipfile.ZipFile(linked) as archive:
        for info in archive.infolist():
            entries.append((info.filename, archive.read(info), info.compress_type))
    names = {e[0] for e in entries}
    for name, path in sorted(dexes.items()) + sorted(libs.items()):
        if name in names:
            raise RuntimeError('duplicate APK entry ' + name)
        entries.append((name, Path(path).read_bytes(), zipfile.ZIP_DEFLATED))
    head = [e for e in entries if e[0] == 'AndroidManifest.xml']
    if len(head) != 1:
        raise RuntimeError('linked APK lacks exactly one manifest')
    with zipfile.ZipFile(target, 'w') as out:
        for name, data, compression in head + sorted(e for e in entries if e[0] != 'AndroidManifest.xml'):
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.compress_type, info.create_system, info.external_attr = compression, 0, 0
            out.writestr(info, data, compress_type=compression, compresslevel=9 if compression == zipfile.ZIP_DEFLATED else None)


def badging_native_code(badging):
    for line in badging.splitlines():
        if line.startswith('native-code:'):
            return sorted(part.strip("'") for part in line.split(':', 1)[1].split())
    return []


def check_native_header(path, abi):
    """Check the stripped library itself, independently of its APK directory."""
    # ELF class and e_machine for EM_X86_64, EM_AARCH64 and EM_ARM.
    elf_class, machine = {'x86_64': (2, 62), 'arm64-v8a': (2, 183), 'armeabi-v7a': (1, 40)}[abi]
    size = 64 if elf_class == 2 else 52
    with path.open('rb') as stream:
        header = stream.read(size)
    # Little endian, current ELF version, shared object (ET_DYN).
    if (len(header) != size or header[:7] != b'\x7fELF' + bytes([elf_class, 1, 1]) or
            header[16:24] != bytes([3, 0, machine, 0, 1, 0, 0, 0])):
        raise RuntimeError('unexpected ELF header for ' + abi)


def build_one(name, spec, root, tc, out, run, scratch):
    source = (root / spec['source']).resolve()
    sources = sorted((source / 'src').rglob('*.kt' if spec['language'] == 'kotlin' else '*.java'))
    native = sorted((source / 'jni').glob('*.c')) if spec['library'] else []
    if not sources or (spec['library'] and len(native) != 1) or (not spec['library'] and (source / 'jni').exists()):
        raise ValueError(name + ': unexpected fixture source layout')
    owned = [source / 'AndroidManifest.xml', *sources, *native, *(source / t for t in spec['tests'])]
    for p in owned:
        if not p.is_file():
            raise ValueError('missing fixture input ' + str(p))
    source_pins = {str(p.relative_to(source)): digest(p) for p in owned}
    work = scratch / name
    classes, tests, dex = work / 'classes', work / 'tests', work / 'dex'
    for d in (classes, tests, dex):
        d.mkdir(parents=True)
    if spec['language'] == 'kotlin':
        kotlinc = (tc.java, '-cp', tc.kotlin_compiler, 'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-reflect', '-jvm-target', '1.8')
        run(*kotlinc, '-no-jdk', '-classpath', str(tc.platform) + os.pathsep + str(tc.kotlin_stdlib), '-d', classes, *sources, timeout=300)
        run(*kotlinc, '-d', tests, *(source / t for t in spec['test_sources']), *(source / t for t in spec['tests']), timeout=300)
        test_output = run(tc.java, '-cp', str(tests) + os.pathsep + str(tc.kotlin_stdlib), spec['test_main'])
        program = [*sorted(classes.rglob('*.class')), tc.kotlin_stdlib]
    else:
        run(tc.javac, '-source', '8', '-target', '8', '-bootclasspath', tc.platform, '-d', classes, *sources)
        if spec['test_main']:
            run(tc.javac, '-d', tests, *(source / t for t in spec['test_sources']), *(source / t for t in spec['tests']))
            test_output = run(tc.java, '-cp', tests, spec['test_main'])
        else:
            test_output = 'no JVM-testable logic; native and launcher behaviour are runtime-only\n'
        program = sorted(classes.rglob('*.class'))
    run(tc.d8, '--release', '--min-api', MIN_API, '--lib', tc.platform, '--output', dex, *program, timeout=300)
    dexes = {p.name: p for p in sorted(dex.glob('classes*.dex'))}
    if 'classes.dex' not in dexes or set(dexes) != {p.name for p in dex.iterdir()}:
        raise RuntimeError(name + ': unexpected dex output')
    libs = {}
    for abi in spec['abis']:
        lib = work / 'lib' / abi / ('lib' + spec['library'] + '.so')
        lib.parent.mkdir(parents=True)
        run(tc.clang, '--target=' + TARGETS[abi], '--sysroot=' + str(tc.sysroot), '-shared', '-fPIC', '-O2', '-std=c11',
            '-Wall', '-Wextra', '-Werror', '-ffile-prefix-map=' + str(source) + '=.', '-fno-ident',
            '-Wl,-soname,lib' + spec['library'] + '.so', '-Wl,--build-id=none', '-Wl,-z,max-page-size=16384',
            '-o', lib, native[0])
        run(tc.strip, '--strip-all', lib)
        check_native_header(lib, abi)
        libs['lib/' + abi + '/' + lib.name] = lib
    # Pin D8 and stripped NDK outputs before packaging. The v2 signature
    # authenticates the signed APK, even if packaging changed its code.
    compiled = {entry: (path.stat().st_size, digest(path)) for entry, path in {**dexes, **libs}.items()}
    linked, unsigned, aligned = work / 'linked.apk', work / 'unsigned.apk', work / 'aligned.apk'
    run(tc.aapt2, 'link', '-o', linked, '--manifest', source / 'AndroidManifest.xml', '-I', tc.platform)
    deterministic_zip(linked, dexes, libs, unsigned)
    run(tc.zipalign, '-f', '4', unsigned, aligned)
    payload = digest(aligned)
    key = work / 'fixture.p12'
    # Disposable test signing identity; deleted with scratch, never published.
    run(tc.keytool, '-genkeypair', '-keystore', key, '-storepass', 'android', '-keypass', 'android', '-alias', 'fixture',
        '-dname', 'CN=Agents Cloud Test Fixture', '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650', '-noprompt')
    apk = out / (name + '.apk')
    run(tc.apksigner, 'sign', '--ks', key, '--ks-key-alias', 'fixture', '--ks-pass', 'pass:android', '--key-pass', 'pass:android',
        '--v1-signing-enabled', 'false', '--v4-signing-enabled', 'false', '--out', apk, aligned)
    certificate = run(tc.apksigner, 'verify', '--verbose', '--print-certs', apk)
    if 'Verified using v2 scheme (APK Signature Scheme v2): true' not in certificate:
        raise RuntimeError(name + ': APK lacks a verified v2 signature')
    if 'uses-permission' in run(tc.aapt2, 'dump', 'permissions', apk):
        raise RuntimeError(name + ': unexpected APK permission')
    badging = run(tc.aapt2, 'dump', 'badging', apk)
    if ("package: name='%s'" % spec['package']) not in badging or \
            ("launchable-activity: name='%s.MainActivity'" % spec['package']) not in badging:
        raise RuntimeError(name + ': unexpected APK identity')
    if 'application-debuggable' in badging:
        raise RuntimeError(name + ': sample APK must not be debuggable')
    if badging_native_code(badging) != sorted(spec['abis']):
        raise RuntimeError(name + ': native-code ABIs differ from ' + ','.join(spec['abis']))
    if apk.stat().st_size > spec['max_bytes']:
        raise RuntimeError(name + ': APK exceeds %d bytes' % spec['max_bytes'])
    with zipfile.ZipFile(apk) as archive:
        entries = [e for e in archive.namelist() if e.startswith('lib/') or e.endswith('.dex')]
        if sorted(entries) != sorted(compiled):
            raise RuntimeError(name + ': APK native or dex entries differ from the build')
        for entry, (size, expected) in compiled.items():
            with archive.open(entry) as stream:
                if archive.getinfo(entry).file_size != size or stream_digest(stream) != expected:
                    raise RuntimeError(name + ': packaged code differs from the build: ' + entry)
    apk.chmod(0o600)
    return {'version': 1, 'fixture': name,
            'scope': 'Offline M6-04 sample APK (proposed set, not owner-approved); no Android execution or installation',
            'package': spec['package'], 'kind': spec['kind'], 'language': spec['language'], 'debuggable': False,
            'permissions': [], 'native_abis': list(spec['abis']),
            'native_libs_sha256': {entry: compiled[entry][1] for entry in sorted(libs)},
            'apk_sha256': digest(apk), 'apk_bytes': apk.stat().st_size, 'payload_sha256': payload,
            'source_sha256': source_pins,
            'test_output': test_output, 'certificate_verification': certificate}


def build(root, sdk, jdk, ndk, kotlinc, out, names=None):
    root = root.resolve()
    out = out.absolute()
    if out.exists():
        raise ValueError('output must be fresh')
    tc = Toolchain(sdk, jdk, ndk, kotlinc)
    tc.check()
    names = list(FIXTURES) if names is None else names
    if not names or len(set(names)) != len(names) or any(n not in FIXTURES for n in names):
        raise ValueError('unknown or repeated fixture name')
    builder = Path(__file__).resolve()
    pinned = tc.inputs + tc.binaries + [builder]
    pins = {str(p): digest(p) for p in pinned}
    out.mkdir(mode=0o700, parents=False)
    env = {'JAVA_HOME': str(tc.jdk), 'PATH': str(tc.jdk / 'bin') + os.pathsep + '/usr/bin:/bin', 'LC_ALL': 'C',
           'JAVA_TOOL_OPTIONS': '-Xmx1g', 'SOURCE_DATE_EPOCH': '347158862', 'TZ': 'UTC'}
    run = runner(out, env)
    try:
        receipts = {}
        with tempfile.TemporaryDirectory(prefix='.build-', dir=out) as scratch:
            for name in names:
                receipts[name] = build_one(name, FIXTURES[name], root, tc, out, run, Path(scratch))
        for p in (out / '.tool-stdout', out / '.tool-stderr'):
            p.unlink()
        if any(digest(Path(path)) != pin for path, pin in pins.items()):
            raise RuntimeError('build input changed')
        for name, receipt in receipts.items():
            source = root / FIXTURES[name]['source']
            if any(digest(source / path) != pin for path, pin in receipt['source_sha256'].items()):
                raise RuntimeError(name + ': fixture input changed')
        common = {'builder_sha256': pins[str(builder)], 'build_tools': BUILD_TOOLS, 'platform': PLATFORM,
                  'ndk_revision': NDK_REVISION, 'kotlin_version': KOTLIN_VERSION, 'min_api': int(MIN_API),
                  'runtime_inputs_sha256': {str(p): pins[str(p)] for p in tc.inputs},
                  'tool_sha256': {str(p): pins[str(p)] for p in tc.binaries}}
        for name, receipt in receipts.items():
            receipt.update(common)
            path = out / (name + '.build-receipt.json')
            path.write_text(json.dumps(receipt, indent=2) + '\n')
            path.chmod(0o600)
        index = {'version': 1, 'kind': 'android-sample-apk-set', 'status': 'proposed; the supported set is an owner decision',
                 'builder_sha256': pins[str(builder)],
                 'apks': {n: {k: r[k] for k in ('package', 'kind', 'native_abis', 'apk_sha256', 'apk_bytes', 'payload_sha256')}
                          for n, r in receipts.items()}}
        (out / 'sample-set.json').write_text(json.dumps(index, indent=2) + '\n')
        (out / 'sample-set.json').chmod(0o600)
        return index
    except BaseException:
        (out / 'FAILED').write_text('Build failed; no installation attempted.\n')
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for flag in ('--sdk', '--jdk', '--ndk', '--kotlinc', '--output'):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument('--only', action='append', choices=sorted(FIXTURES), help='build only this fixture (repeatable)')
    a = p.parse_args()
    for path in (a.sdk, a.jdk, a.ndk, a.kotlinc, a.output):
        if not path.is_absolute():
            p.error('paths must be absolute')
    index = build(Path(__file__).resolve().parents[2], a.sdk, a.jdk, a.ndk, a.kotlinc, a.output, a.only)
    print(json.dumps({'output': str(a.output), 'apks': index['apks'], 'installed': False}))


if __name__ == '__main__':
    main()
