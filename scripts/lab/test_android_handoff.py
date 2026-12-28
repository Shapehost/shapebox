"""Reconstruct B.3a from Linux coordinator stdout using simulated release tools."""
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_disposable_builder as builder  # noqa: E402
import android_handoff as handoff  # noqa: E402
import release_n_android as release  # noqa: E402
import test_release_n_build as fixtures  # noqa: E402


class AndroidHandoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with fixtures.setup() as (base, _):
            cfg = fixtures.tool.Config(base.checkout, base.rev, base.day, base.tools,
                                       fixtures.tool.KEY_MODE, linux_go=fixtures.LINUX_GO)
            host = fixtures.FakeHost(cfg)
            record = fixtures.tool.build(cfg, host)
            cls.record = fixtures.tool.record_text(record).encode()
            cls.rev = cfg.rev
            directory = cfg.tools / 'plan'
            args = ['prepare', '--tools', str(cfg.tools), '--rev', cfg.rev, '--day', cfg.day,
                    '--record-sha256', fixtures.sha(cls.record), '--directory', str(directory),
                    '--linux-go', fixtures.LINUX_GO]
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                if builder.main(args, host) != 0:
                    raise AssertionError(stderr.getvalue())
            cls.receipt = stdout.getvalue().encode()
            cls.script = (directory / builder.SCRIPT).read_bytes()
            cls.plan = (directory / 'plan.json').read_bytes()

    def check(self, *, rev=None, record=None, receipt=None, record_pin=None, receipt_pin=None):
        record = self.record if record is None else record
        receipt = self.receipt if receipt is None else receipt
        return handoff.check(self.rev if rev is None else rev, record,
                             fixtures.sha(record) if record_pin is None else record_pin, receipt,
                             fixtures.sha(receipt) if receipt_pin is None else receipt_pin)

    def test_exact_bytes_after_coordinator_files_are_gone(self):
        self.assertEqual(self.check(), (self.script, self.plan))

    def test_independent_pins_and_revision(self):
        for args in ({'record_pin': fixtures.sha(self.receipt)}, {'receipt_pin': fixtures.sha(self.record)},
                     {'rev': self.rev[:8] + 'f' * 32}):
            with self.subTest(args=args), self.assertRaises(release.Refused):
                self.check(**args)

    def test_noncanonical_stdout_even_with_fresh_pins(self):
        for field in ('record', 'receipt'):
            raw = getattr(self, field)
            for changed in (raw.rstrip(), b' ' + raw, json.dumps(json.loads(raw)).encode() + b'\n'):
                with self.subTest(field=field, size=len(changed)), self.assertRaises(release.Refused):
                    self.check(**{field: changed})

    def test_receipt_must_describe_the_exact_unqualified_plan(self):
        for key, value in (('builder_sha256', '0' * 64), ('plan_sha256', '0' * 64),
                           ('smbios_uuid', 'invalid'), ('smbios_uuid', '00000000-0000-0000-0000-000000000000'),
                           ('qualified', True), ('qualified', 0)):
            receipt = json.loads(self.receipt)
            receipt[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(release.Refused):
                self.check(receipt=release.dumps(receipt).encode())

    def test_wrong_profile_version_or_format_even_with_matching_plan(self):
        for field in ('profile', 'version', 'format'):
            record = json.loads(self.record)
            if field == 'profile':
                record['mac_shapebox_sha256'] = record.pop('linux_amd64_shapebox_sha256')
            elif field == 'version':
                record['version'] = 'v0.0.0-lab+m5.abcdef12'
            else:
                record['format'] = 3
            raw = fixtures.tool.record_text(record).encode()
            receipt = json.loads(self.receipt)
            # Avoid a stale plan digest masking an invalid release field.
            _, plan = builder.render(record, fixtures.sha(raw), receipt['smbios_uuid'])
            receipt['plan_sha256'] = fixtures.sha(plan.encode())
            with self.subTest(field=field), self.assertRaises(release.Refused):
                self.check(record=raw, receipt=release.dumps(receipt).encode())

    def test_invalid_guest_agent_digest(self):
        record = json.loads(self.record)
        record['manifest_files']['bin/guest-agent'] = 'x' * 64
        with self.assertRaises(release.Refused):
            self.check(record=fixtures.tool.record_text(record).encode())


if __name__ == '__main__':
    unittest.main()
