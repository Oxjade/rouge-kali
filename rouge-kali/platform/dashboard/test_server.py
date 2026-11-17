#!/usr/bin/env python3
"""Tests for the dashboard's artifact-path safety check.

Run from platform/ with:
    python3 -m unittest dashboard.test_server
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
if str(PLATFORM_ROOT) not in sys.path:
    sys.path.insert(0, str(PLATFORM_ROOT))

from dashboard.server import resolve_artifact


class TestResolveArtifact(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.inside = os.path.join(self.root, "out.txt")
        with open(self.inside, "w") as fh:
            fh.write("hello")
        self.outside_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.outside_dir)
        self.outside = os.path.join(self.outside_dir, "secret.txt")
        with open(self.outside, "w") as fh:
            fh.write("nope")

    def test_inside_root_ok(self):
        self.assertEqual(resolve_artifact(self.root, self.inside),
                         os.path.realpath(self.inside))

    def test_outside_root_blocked(self):
        self.assertIsNone(resolve_artifact(self.root, self.outside))

    def test_traversal_blocked(self):
        sneaky = os.path.join(self.root, "..", "..", "etc", "passwd")
        self.assertIsNone(resolve_artifact(self.root, sneaky))

    def test_missing_or_empty(self):
        self.assertIsNone(resolve_artifact(self.root, ""))
        self.assertIsNone(resolve_artifact(self.root,
                                           os.path.join(self.root, "nope.txt")))

    def test_directory_blocked(self):
        self.assertIsNone(resolve_artifact(self.root, self.root))


if __name__ == "__main__":
    unittest.main()
