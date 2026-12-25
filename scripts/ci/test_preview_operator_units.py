"""Check the operator example's account and descriptor contract offline."""

import configparser
import unittest
from pathlib import Path


EXAMPLES = Path(__file__).resolve().parents[2] / "docs/operator/examples"


def section(suffix, name):
    unit = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    unit.optionxform = str
    with (EXAMPLES / ("shapebox-preview-operator" + suffix)).open() as source:
        unit.read_file(source)
    return unit[name]


class OperatorActivation(unittest.TestCase):
    def test_listener(self):
        sock = section(".socket", "Socket")
        self.assertEqual(sock["ListenStream"], "/run/shapebox-preview-operator/answer.sock")
        self.assertEqual(sock["SocketUser"], "root")
        self.assertEqual(sock["SocketGroup"], "shapebox-cp")
        self.assertEqual(sock["SocketMode"], "0660")
        self.assertEqual(sock["DirectoryMode"], "0700")
        self.assertEqual(sock["Accept"], "yes")
        self.assertNotIn("Service", sock)
        self.assertEqual(sock["RemoveOnStop"], "yes")

    def test_responder(self):
        service = section("@.service", "Service")
        self.assertEqual(service["User"], "shapebox-operator")
        self.assertEqual(service["Group"], "shapebox-operator")
        self.assertEqual(service["StandardInput"], "socket")
        self.assertEqual(service["StandardOutput"], "journal")
        self.assertEqual(service["StandardError"], "journal")
        self.assertEqual(service["NoNewPrivileges"], "yes")
        self.assertEqual(service["ExecStart"].split(), [
            "/opt/shapebox/bin/shapebox", "preview-operator", "answer",
            "--review", "/var/lib/shapebox-operator/review.json",
            "--review-sha256", "REVIEW_SHA256", "--minimum-invalid-through", "FLOOR",
        ])


if __name__ == "__main__":
    unittest.main()
