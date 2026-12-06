#!/usr/bin/env python3
"""Tests for doc_citations.py. Run: python3 -I -B scripts/ci/test_doc_citations.py"""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import doc_citations as dc  # noqa: E402


def git(root, *args):
    subprocess.run(("git", "-C", root) + args, check=True, capture_output=True)


class ExtractTest(unittest.TestCase):
    def test_only_whole_span_file_citations(self):
        text = (
            "Not citations: `127.0.0.1:18443`, `https://x.test:8443/a`, `12:30`, `3:1`,\n"
            "`1.1.1.1:53`, `db.internal:5432`, `data.ext4:1073741824`, `a.go:12 x`,\n"
            "`{a.go:1,b.go:2}`, `fleet/X.json`, plain a.go:12 and (b.py:3).\n"
            "\n"
            "Citations: `internal/a/x.go:12`, `x.go:3-4`, `docs/a.md:4,9-11`, `y.py:2–5`.\n"
        )
        got = [(c.cited, c.specs, c.continuation) for c in dc.extract("docs/d.md", text)]
        self.assertEqual(got, [
            ("internal/a/x.go", "12", False), ("x.go", "3-4", False),
            ("docs/a.md", "4,9-11", False), ("y.py", "2–5", False),
        ])

    def test_continuations_bind_within_row_or_paragraph(self):
        text = (
            "| W1 | `Start` (`fleet.go:560`) | `entries[id]` (`:510`) |\n"
            "| W2 | orphan (`:7`) |\n"
            "Para `journal.go:190`, and\n"
            "wrapped `:200`.\n"
            "\n"
            "New paragraph `:5`.\n"
        )
        got = [(c.cited, c.specs, c.continuation, c.line) for c in dc.extract("d.md", text)]
        self.assertEqual(got, [
            ("fleet.go", "560", False, 1), ("fleet.go", "510", True, 1),
            ("journal.go", "190", False, 3), ("journal.go", "200", True, 4),
        ])

    def test_names_before(self):
        text = "Done. The issuer refuses `NewLeaf` in \"the CA cannot cover\" via CheckLifetime (`pki.go:186`)"
        c = dc.extract("d.md", text)[0]
        self.assertEqual(c.names, ["CheckLifetime", "the CA cannot cover", "NewLeaf"])
        c = dc.extract("d.md", "| a | `x.go:1` | `y.go:2` |")[1]
        self.assertEqual(c.names, [])

    def test_content_verdict(self):
        lines = ["package x", "", "func KeyID() {}", "x", "x", "x", "x", "x", "x", "y := key_id"]
        self.assertEqual(dc.content_verdict(lines, "3", ["key_id"])[0], "ok")
        self.assertEqual(dc.content_verdict(lines, "6", ["KeyID"])[0], "near")
        self.assertEqual(dc.content_verdict(lines, "10", ["package x"]), ("stale", [1]))
        self.assertEqual(dc.content_verdict(lines, "1", ["Absent"])[0], "absent")
        self.assertEqual(dc.content_verdict(lines, "1", [])[0], "unchecked")

    def test_range_problem(self):
        lines = ["a", "", "c"]
        self.assertEqual(dc.range_problem(lines, "1,3"), "")
        self.assertEqual(dc.range_problem(lines, "1-2"), "line 2 is blank")
        self.assertEqual(dc.range_problem(lines, "4"), "past the end of the file (3 lines)")
        self.assertEqual(dc.range_problem(lines, "3-1"), "invalid line range")
        self.assertEqual(dc.format_specs([(1, 1), (4, 6)], "1,2–3"), "1,4–6")

    def test_scanned_docs_rule(self):
        for p, want in {
            "docs/design/a.md": True, "README.md": True, "SECURITY.md": True,
            "docs/reports/x-2026-11-30.md": False, "docs/reports/sub/x-2026-11-30.md": False,
            "docs/reports/evidence/a/private/n.md": False, "docs/runbooks/m5-x.md": False,
            "docs/m5-node-renewal-crash.md": True, "docs/a.txt": False, "internal/a.md": False,
        }.items():
            self.assertEqual(dc.is_scanned_doc(p), want, p)


class HunkMapperTest(unittest.TestCase):
    def test_insert_delete_replace(self):
        diff = "\n".join([
            "@@ -2,0 +3,2 @@",   # two lines inserted after old line 2
            "@@ -5,1 +6,0 @@",   # old line 5 deleted
            "@@ -8,2 +9,3 @@",   # old 8-9 replaced by three lines
        ])
        fn = dc.hunk_mapper(diff)
        self.assertEqual([fn(n) for n in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10)],
                         [1, 2, 5, 6, None, 7, 8, None, None, 12])


class RepoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "t@example.test")
        git(self.root, "config", "user.name", "t")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.root, rel)) as f:
            return f.read()

    def commit(self, msg):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", msg)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = dc.main(["--root", self.root] + list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_resolve(self):
        self.write("internal/a/plan.go", "package a\n")
        self.write("internal/b/plan.go", "package b\n")
        self.write("internal/c/only.go", "package c\n")
        self.write("docs/design/near.md", "x\n")
        self.write("docs/reports/evidence/e/private/only2.go", "x\n")
        repo = dc.Repo(self.root)
        self.assertEqual(repo.resolve("docs/d.md", "only.go"), ("internal/c/only.go", ["internal/c/only.go"]))
        self.assertEqual(repo.resolve("docs/design/x.md", "near.md")[0], "docs/design/near.md")
        self.assertEqual(repo.resolve("docs/d.md", "plan.go"), (None, ["internal/a/plan.go", "internal/b/plan.go"]))
        self.assertEqual(repo.resolve("docs/d.md", "a/plan.go")[0], "internal/a/plan.go")
        self.assertEqual(repo.resolve("docs/d.md", "only2.go"), (None, []))

    def test_ambiguous_name_is_an_error_and_never_fixed(self):
        self.write("internal/a/plan.go", "package a\n\nfunc A() {}\n")
        self.write("internal/b/plan.go", "package b\n\nfunc B() {}\n")
        doc = "`internal/a/plan.go:3` and `B` in `plan.go:3`, `:1`.\n"
        self.write("docs/d.md", doc)
        self.commit("one")
        self.write("internal/a/plan.go", "package a\n\n// x\nfunc A() {}\n")
        self.write("internal/b/plan.go", "package b\n\n// x\nfunc B() {}\n")
        self.commit("two")
        rc, out, err = self.run_main("--fix")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("plan.go:3\tambiguous file name (2 files: internal/a/plan.go, internal/b/plan.go)", out)
        self.assertIn("plan.go:1\tambiguous file name", out)  # its continuation
        self.assertEqual(self.read("docs/d.md"), "`internal/a/plan.go:4` and `B` in `plan.go:3`, `:1`.\n")

    def test_pin_may_wrap(self):
        self.write("internal/x/x.go", "package x\n\nfunc F() {}\n")
        self.commit("one")
        one = subprocess.run(("git", "-C", self.root, "rev-parse", "HEAD"), check=True,
                             capture_output=True, text=True).stdout.strip()[:8]
        self.write("internal/x/x.go", "package x\n")
        self.write("docs/d.md", "`F` (`internal/x/x.go:3` at\n`%s`) moved.\n" % one)
        self.commit("two")
        rc, out, err = self.run_main("--all")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("history=pinned", out)

    def test_fix_follows_history(self):
        code = "".join("func F%d() {}\n" % i for i in range(1, 21))
        self.write("internal/x/x.go", code)
        self.write("docs/d.md", "\n".join([
            "# D",
            "",
            "`F5` is at `internal/x/x.go:5` and F7-F8 at `x.go:7-8`, `:9`.",
            "Edited `F12` (`internal/x/x.go:12`); gone `F15` (`internal/x/x.go:15`).",
            "Unchanged `F2` (`internal/x/x.go:2`). Wrong from the start: `func F3` (`internal/x/x.go:18`).",
            "",
        ]))
        self.write("docs/reports/r-2026-11-30.md", "`internal/x/x.go:5`\n")
        self.write("docs/runbooks/m5-x.md", "`internal/x/x.go:5`\n")
        self.commit("one")
        one = subprocess.run(("git", "-C", self.root, "rev-parse", "HEAD"), check=True,
                             capture_output=True, text=True).stdout.strip()
        with open(os.path.join(self.root, "docs/d.md"), "a") as f:
            f.write("Pinned `internal/x/x.go:5` at `%s`; pinned past end `internal/x/x.go:30` at `%s`.\n"
                    % (one[:8], one[:8]))
        lines = code.splitlines()
        lines[11] = "func F12(a int) {}"
        del lines[14]
        lines = lines[:3] + ["// new", "// lines"] + lines[3:]
        self.write("internal/x/x.go", "\n".join(lines) + "\n")
        self.commit("two")

        rc, out, err = self.run_main()
        self.assertEqual(rc, 1, err)
        self.assertIn("1 structurally broken", err)
        pinned = [ln for ln in out.splitlines() if "history=pinned" in ln]
        self.assertEqual(len(pinned), 1, out)
        self.assertIn("internal/x/x.go:30\tpast the end of the file (20 lines)", pinned[0])
        report = {ln.split("\t")[1]: ln for ln in out.splitlines() if "pinned" not in ln}
        self.assertIn("history=moved\tmapped=7", report["internal/x/x.go:5"])
        self.assertIn("history=fuzzy\tmapped=14", report["internal/x/x.go:12"])
        self.assertIn("history=changed", report["internal/x/x.go:15"])
        self.assertIn("content=stale", report["internal/x/x.go:18"])
        self.assertNotIn("internal/x/x.go:2", report)
        self.assertIn("continuation(uncertain)", report["internal/x/x.go:9"])

        rc, out, err = self.run_main("--fix")
        self.assertIn("4 fixed", err)
        doc = self.read("docs/d.md")
        self.assertIn("`internal/x/x.go:7` and F7-F8 at `x.go:9-10`, `:11`.", doc)
        self.assertIn("(`internal/x/x.go:12`); gone", doc)  # fuzzy: not without --fix-fuzzy
        self.assertIn("(`internal/x/x.go:2`)", doc)
        self.assertIn("Pinned `internal/x/x.go:5` at", doc)
        self.assertEqual(self.read("docs/reports/r-2026-11-30.md"), "`internal/x/x.go:5`\n")
        self.assertEqual(self.read("docs/runbooks/m5-x.md"), "`internal/x/x.go:5`\n")

        git(self.root, "checkout", "-q", "--", "docs")
        rc, out, err = self.run_main("--fix", "--fix-fuzzy")
        self.assertIn("(`internal/x/x.go:14`); gone", self.read("docs/d.md"))

    def test_history_starts_where_the_citation_was_written(self):
        # The citation (and its continuation) is written in one; the code
        # moves in two; three edits the citing line for another reason and
        # leaves the stale numbers: blame now points at three, after the move.
        self.write("internal/x/x.go", "package x\n\nfunc Gee() {}\nfunc Haw() {}\n")
        self.write("docs/d.md", "`Gee` is at `internal/x/x.go:3`, `Haw` at `:4`.\n")
        self.commit("one")
        self.write("internal/x/x.go", "package x\n\n" + "//\n" * 6 + "func Gee() {}\nfunc Haw() {}\n")
        self.commit("two")
        self.write("docs/d.md", "`Gee` is at `internal/x/x.go:3`, `Haw` at `:4`, still.\n")
        self.commit("three")
        rc, out, err = self.run_main("--fix")
        self.assertIn("internal/x/x.go:3\t-\tcontent=stale\tbase=ok\thistory=moved\tfixed=9", out)
        self.assertEqual(self.read("docs/d.md"), "`Gee` is at `internal/x/x.go:9`, `Haw` at `:10`, still.\n")

    def test_anchor_follows_edited_register_row(self):
        reg = "# R\n| <a name=\"sec-03\"></a>**SEC-03** | a |\n| <a name=\"sec-04\"></a>**SEC-04** | b |\n"
        self.write("docs/security/findings-register.md", reg)
        self.write("docs/d.md", "[SEC-04](security/findings-register.md#sec-04) (`docs/security/findings-register.md:3`)\n")
        self.commit("one")
        reg = reg.replace("| a |", "| a, edited |").replace("| b |", "| b, edited |")
        reg = reg.replace("# R\n", "# R\n| <a name=\"sec-02\"></a>**SEC-02** | new |\n")
        self.write("docs/security/findings-register.md", reg)
        self.commit("two")
        rc, out, err = self.run_main("--fix")
        self.assertIn("history=relocated\tfixed=4", out)
        self.assertIn("`docs/security/findings-register.md:4`", self.read("docs/d.md"))

    def test_document_pin(self):
        self.write("internal/x/x.go", "package x\n\nfunc F() {}\n")
        self.commit("one")
        one = subprocess.run(("git", "-C", self.root, "rev-parse", "HEAD"), check=True,
                             capture_output=True, text=True).stdout.strip()[:8]
        self.write("internal/x/x.go", "package x\n")
        self.write("docs/d.md", "<!-- citations pinned at %s -->\n`F` is at `internal/x/x.go:3`;"
                   " own pin `internal/x/x.go:1` at `%s`.\n" % (one, one))
        self.commit("two")
        rc, out, err = self.run_main("--all")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(out.count("history=pinned"), 2, out)
        self.assertIn("internal/x/x.go:3\t-\tcontent=unchecked", out)

    def test_broken_citation_fails(self):
        self.write("internal/x/x.go", "package x\n\nfunc F() {}\n")
        self.write("docs/d.md", "`internal/x/x.go:2` and `internal/x/x.go:9` and `internal/x/gone.go:1`\n")
        self.commit("one")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("3 structurally broken", err)
        self.assertIn("line 2 is blank", out)
        self.assertIn("past the end of the file (3 lines)", out)
        self.assertIn("file does not exist", out)


if __name__ == "__main__":
    unittest.main()
