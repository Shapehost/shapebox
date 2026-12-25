"""Compare both published packages with this checkout without executing them."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m3_executor_review as review  # noqa: E402
from m3_browser_executor import stage, stage_cold_navigation  # noqa: E402


# History verification is separate so this check works in a shallow checkout.
SOURCE_MERGE = '8e128dd4278543c2ade6931c96e0cae32364c23a'


class PublishedExecutors(unittest.TestCase):
    def test_published_packages(self):
        for cold, runbook, stager in (
                (False, 'm3-loopback-origin.md', stage),
                (True, 'm3-cold-navigation.md', stage_cold_navigation)):
            with self.subTest(runbook=runbook), tempfile.TemporaryDirectory() as work:
                text = (review.ROOT / 'docs/runbooks' / runbook).read_text(encoding='utf-8')
                if cold:
                    sources, staged = review.cold_published(text, SOURCE_MERGE)
                else:
                    pins = review.published(text, SOURCE_MERGE)
                    sources = {path: pins[path] for path in review.SOURCES}
                    staged = {Path(path).name: pin for path, pin in pins.items()
                              if Path(path).name in review.STAGED}
                for path, pin in sources.items():
                    self.assertEqual(review.digest(review.ROOT / path), pin, path)
                directory = Path(work).resolve() / 'stage'
                stager.stage(directory)
                review.check_stage(directory, staged, cold=cold)


if __name__ == '__main__':
    unittest.main()
