import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).parent
BUILDERS = ('build-linux-rootfs.sh', 'build-desktop-rootfs.sh', 'build-android-rootfs.sh')


class GuestAgentUnitDelegationTests(unittest.TestCase):
    """BRW-31: the guest agent creates one cgroup leaf per PTY session below its
    own service cgroup, which systemd supports only for a delegated unit."""

    def test_every_guest_agent_unit_is_delegated(self):
        for builder in BUILDERS:
            with self.subTest(builder=builder):
                source = (HERE / builder).read_text()
                units = re.findall(r'cat > "\$root/etc/systemd/system/guest-agent\.service" <<\'UNIT\'\n(.*?)\nUNIT\n', source, re.S)
                self.assertEqual(len(units), 1)
                service = units[0].split('[Service]\n', 1)[1].split('\n[', 1)[0].splitlines()
                self.assertIn('Delegate=yes', service)
                self.assertNotIn('KillMode=process', service)
                self.assertNotIn('KillMode=none', service)


if __name__ == '__main__':
    unittest.main()
