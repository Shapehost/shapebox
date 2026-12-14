"""One-shot LAB-07 queue for short, explicitly authorized parent-local jobs.

The coordinator owns the job lock, approved callbacks, cleanup and evidence
directory. A journal is never resumed. An unfinished intent requires separate
reconciliation even if there is no final handoff (for example after power loss).
"""
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Callable, NamedTuple

from . import recheck
from .recheck import CapacityWindow, Sample, require


class Unit(NamedTuple):
    name: str
    seconds: int
    run: Callable[[Sample], bool]


def _record(stream, event, **fields):
    stream.write(json.dumps(dict(event=event, utc=time.time(), **fields), allow_nan=False) + '\n')
    stream.flush()
    os.fsync(stream.fileno())


def _journal(path):
    path = Path(path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, 'journal_directory')
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=directory)
        try:
            os.fsync(directory)
            return os.fdopen(fd, 'w', encoding='ascii')
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(directory)


def _same_journal(path, original, length):
    try:
        current = Path(path).lstat()
    except OSError:
        return False
    return (os.path.samestat(original, current) and stat.S_ISREG(current.st_mode)
            and current.st_uid == os.geteuid() and stat.S_IMODE(current.st_mode) == 0o600
            and current.st_nlink == 1 and current.st_size == length)


def _budget(window, seconds):
    require(recheck.elapsed() + seconds < window.deadline and
            time.time() + seconds < window.expires, 'cleanup_reserve')


def run_queue(window: CapacityWindow, units, *, authorize, cleanup_seconds, journal):
    """Require authorize(unit) before reading and dispatch, authorize(None) for settlement.

    Only True admits a step. Only True from the bounded synchronous callback
    acknowledges completion. A handoff is never a cleanup receipt.
    """
    units = tuple(units)
    require(type(window) is CapacityWindow and window.last is None and not window.stopped,
            'fresh_window')
    require(type(cleanup_seconds) is int and cleanup_seconds > 0 and callable(authorize), 'queue_policy')
    require(units and all(type(u) is Unit and isinstance(u.name, str) and
                          re.fullmatch('[a-z][a-z0-9_-]{0,62}', u.name) and callable(u.run)
                          and type(u.seconds) is int and 0 < u.seconds < window.gap for u in units)
            and len({u.name for u in units}) == len(units), 'unit_plan')
    completed = []
    uncertain = None
    # Even interrupted directory sync can leave an exclusive attempt file.
    window.stopped = True
    with _journal(journal) as stream:
        original = os.fstat(stream.fileno())
        length = 0

        def verify():
            require(_same_journal(journal, original, length), 'journal_changed')

        def record(event, **fields):
            nonlocal length
            verify()
            _record(stream, event, **fields)
            length = stream.tell()
            verify()

        try:
            window.stopped = False
            record('plan', units=[dict(name=u.name, seconds=u.seconds) for u in units],
                   expires=window.expires, cleanup_seconds=cleanup_seconds,
                   gap_seconds=window.gap, memory_floor_bytes=window.memory_floor)
            for unit in units:
                require(authorize(unit) is True, 'unit_permission')
                _budget(window, window.gap + unit.seconds + cleanup_seconds)
                sample = window.check()
                require(authorize(unit) is True, 'unit_permission')
                uncertain = unit.name
                record('intent', unit=uncertain, available=sample.available,
                       projected=sample.projected, memory=sample.memory)
                # A durable intent may block in fsync after approval changed.
                require(authorize(unit) is True, 'unit_permission')
                verify()
                _budget(window, unit.seconds + cleanup_seconds)
                start = recheck.elapsed()
                require(0 <= start - window.last < window.gap - unit.seconds, 'preflight_age')
                require(unit.run(sample) is True, 'unconfirmed_unit')
                require(0 <= recheck.elapsed() - start <= unit.seconds, 'unit_overrun')
                record('completed', unit=unit.name)
                completed.append(unit.name)
                uncertain = None
            require(authorize(None) is True, 'settlement_permission')
            _budget(window, window.gap + cleanup_seconds)
            sample = window.check()
            require(authorize(None) is True, 'settlement_permission')
            _budget(window, cleanup_seconds)
            require(0 <= recheck.elapsed() - window.last <= window.gap, 'stale_check')
            record('settled', available=sample.available,
                   projected=sample.projected, memory=sample.memory)
        finally:
            window.stopped = True
            # Never append a handoff to a moved or truncated attempt.
            # Preserve the original interruption and the last synced intent.
            if _same_journal(journal, original, length):
                record('cleanup_handoff', completed=completed, uncertain=uncertain)
    # A recorded settlement describes the observation only. Do not return
    # success if persisting the handoff consumed the cleanup reserve.
    require(authorize(None) is True, 'settlement_permission')
    verify()
    _budget(window, cleanup_seconds)
    require(0 <= recheck.elapsed() - window.last <= window.gap, 'stale_check')
    return sample
