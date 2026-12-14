#!/usr/bin/env python3
"""Pipe one approved, non-secret fixture to the local release-N receiver."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))
from release_n_stage import (CHUNK, DIST, INPUTS, MAX_BYTES, Refused, interrupted,  # noqa: E402
                             private_directory, require, same_name)

MAX_SECONDS = 1800


def remaining(deadline):
    seconds = deadline - time.monotonic()
    require(seconds > 0, 'transfer timed out')
    return seconds


def pump(source, original, source_directory, inputs, name, size, pin, pipe, deadline):
    digest = hashlib.sha256()
    left = size
    os.set_blocking(pipe, False)
    with selectors.DefaultSelector() as selector:
        selector.register(pipe, selectors.EVENT_WRITE)
        while left:
            block = os.read(source, min(CHUNK, left))
            require(block, 'short source')
            left -= len(block)
            digest.update(block)
            # Withhold the final block until source checks pass. On failure,
            # even a clean pipe close cannot look like successful delivery.
            if not left:
                require(not os.read(source, 1), 'source grew')
                require(digest.hexdigest() == pin, 'source digest mismatch')
                with private_directory(source_directory, original.st_uid) as current_inputs:
                    require(os.path.samestat(os.fstat(inputs), os.fstat(current_inputs)),
                            'source directory replaced')
                    same_name(current_inputs, name, source)
                current = os.fstat(source)
                require(current.st_ctime_ns == original.st_ctime_ns, 'source changed')
            view = memoryview(block)
            while view:
                require(selector.select(remaining(deadline)), 'transfer timed out')
                try:
                    written = os.write(pipe, view)
                except BlockingIOError:
                    continue
                require(written > 0, 'short pipe write')
                view = view[written:]


def send(source_directory, directory, name, size, pin, timeout=MAX_SECONDS):
    require(name in INPUTS or DIST.fullmatch(name), 'unknown input name')
    require(type(size) is int and 0 < size <= MAX_BYTES, 'invalid byte count')
    require(re.fullmatch('[a-f0-9]{64}', pin), 'invalid SHA-256')
    require(type(timeout) is int and 0 < timeout <= MAX_SECONDS, 'invalid timeout')
    deadline = time.monotonic() + timeout
    uid = os.geteuid()
    with private_directory(source_directory, uid) as inputs, private_directory(directory, uid) as stage:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, dir_fd=inputs), 'rb', buffering=0) as source:
            info = os.fstat(source.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                    and not info.st_mode & 0o022 and info.st_size == size, 'unsafe source or wrong size')
            command = [sys.executable, '-I', '-B', str(LAB / 'release_n_stage.py'),
                       *(['--fixture'] if uid else []), '--directory', directory,
                       '--name', name, '--bytes', str(size), '--sha256', pin]
            with subprocess.Popen(command, stdin=subprocess.PIPE, bufsize=0, env={},
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
                try:
                    with child.stdin:
                        pump(source.fileno(), info, source_directory, inputs, name, size, pin,
                             child.stdin.fileno(), deadline)
                    require(child.wait(timeout=remaining(deadline)) == 0, 'receiver refused transfer')
                finally:
                    # EOF lets the receiver remove private partial files first.
                    if child.poll() is None:
                        child.stdin.close()
                        try:
                            child.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            child.kill()
                            child.wait()
            with private_directory(directory, uid) as current:
                require(os.path.samestat(os.fstat(stage), os.fstat(current)), 'stage replaced')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--source-directory', required=True)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--name', required=True)
    parser.add_argument('--bytes', type=int, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--timeout', type=int, default=MAX_SECONDS)
    args = parser.parse_args()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    try:
        send(args.source_directory, args.directory, args.name, args.bytes, args.sha256, args.timeout)
    except (OSError, Refused, subprocess.TimeoutExpired) as exc:
        print(f'send failed: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
