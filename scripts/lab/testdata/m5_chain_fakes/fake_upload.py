#!/usr/bin/python3 -I
"""Fake upload for the M5 chain driver's dry run (see fake_lab.py)."""
import runpy
import sys
from pathlib import Path

sys.exit(runpy.run_path(str(Path(sys.argv[0]).resolve().parent / 'fake_lab.py'))['main']('upload'))
