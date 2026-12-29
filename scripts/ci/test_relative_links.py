#!/usr/bin/env python3
"""Focused tests for check-relative-links.py."""

from __future__ import annotations

import importlib.util
import os
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("check-relative-links.py")
spec = importlib.util.spec_from_file_location("check_relative_links", SCRIPT)
assert spec and spec.loader
checker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = checker
spec.loader.exec_module(checker)


def git(root: Path, *args: str) -> None:
    subprocess.run(("git", "-C", str(root), *args), check=True, capture_output=True)


class RelativeLinksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "test@example.test")
        git(self.root, "config", "user.name", "test")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "fixture")

    def check(self) -> list[str]:
        return checker.check_links(self.root)

    def test_valid_paths_fragments_images_titles_and_external_urls(self) -> None:
        self.write("README.md", "# Home\n\n[guide](docs/guide.md#details \"title\")\n![image](assets/icon.svg)\n[site](https://example.test/missing.md#nope)\n[mail](mailto:a@example.test)\n")
        self.write("docs/guide.md", "# Guide\n\n## Details\n")
        self.write("assets/icon.svg", "svg")
        self.commit()
        self.assertEqual(self.check(), [])

    def test_reference_definition_and_directory(self) -> None:
        self.write("README.md", "[guide][g]\n\n[g]: docs/guide.md\n[tree](docs/)\n")
        self.write("docs/guide.md", "# Guide\n")
        self.commit()
        self.assertEqual(self.check(), [])

    def test_missing_target_and_fragment(self) -> None:
        self.write("README.md", "[missing](docs/nope.md)\n[anchor](docs/guide.md#missing)\n")
        self.write("docs/guide.md", "# Guide\n")
        self.commit()
        problems = self.check()
        self.assertEqual(len(problems), 2)
        self.assertIn("docs/nope.md", problems[0])
        self.assertIn("no matching Markdown fragment", problems[1])

    def test_escape_from_repository_is_rejected(self) -> None:
        self.write("docs/README.md", "[outside](../../secret.md)\n")
        self.commit()
        problems = self.check()
        self.assertEqual(len(problems), 1)
        self.assertIn("escapes the repository", problems[0])

    def test_duplicate_and_html_fragments(self) -> None:
        self.write("README.md", "[one](docs/guide.md#heading-1) [two](docs/guide.md#named)\n")
        self.write("docs/guide.md", "# Heading\n# Heading\n<a name=\"named\"></a>\n")
        self.commit()
        self.assertEqual(self.check(), [])
        self.write("README.md", "[bad](docs/guide.md#named)\n")
        self.write("docs/guide.md", "# Heading\n<a name=\"named\"></a>\n<a name=\"named\"></a>\n")
        self.commit()
        self.assertEqual(self.check(), [])

    def test_fenced_code_is_ignored_and_untracked_markdown_is_ignored(self) -> None:
        self.write("README.md", "```markdown\n[missing](nope.md)\n~~~\n[also-missing](nope.md)\n~~~\n")
        self.write("ignored.md", "[missing](nope.md)\n")
        git(self.root, "add", "README.md")
        git(self.root, "commit", "-qm", "fixture")
        self.assertEqual(self.check(), [])

    def test_fenced_heading_and_html_anchor_are_ignored(self) -> None:
        self.write("README.md", "[guide](docs/guide.md#hidden)\n")
        self.write("docs/guide.md", "```html\n<a name=\"hidden\"></a>\n# Hidden\n```\n# Visible\n")
        self.commit()
        problems = self.check()
        self.assertEqual(len(problems), 1)
        self.assertIn("no matching Markdown fragment", problems[0])

    def test_source_line_fragment_is_ignored_after_path_check(self) -> None:
        self.write("README.md", "[guide](docs/guide.md#L46)\n")
        self.write("docs/guide.md", "# Guide\n")
        self.commit()
        self.assertEqual(self.check(), [])

    def test_query_and_percent_encoded_target(self) -> None:
        self.write("README.md", "[guide](docs/my%20guide.md?view=full#details)\n")
        self.write("docs/my guide.md", "# Guide\n## Details\n")
        self.commit()
        self.assertEqual(self.check(), [])

    def test_percent_encoded_hash_stays_in_path(self) -> None:
        self.write("README.md", "[guide](docs/my%23guide.md#details)\n")
        self.write("docs/my#guide.md", "# Guide\n## Details\n")
        self.commit()
        self.assertEqual(self.check(), [])


if __name__ == "__main__":
    unittest.main()
