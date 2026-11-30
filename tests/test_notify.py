"""Smoke tests for the Faultlab crash notifier."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTIFY = ROOT / "bin" / "faultlab-crash-notify"


class NotifyTests(unittest.TestCase):
    def test_test_mode_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, FAULTLAB_NOTIFY_STATE_DIR=tmp)
            proc = subprocess.run(
                [sys.executable, str(NOTIFY), "--test", "--dry-run"],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("test notification", proc.stdout)
        self.assertIn("Close this terminal", proc.stdout)

    def test_help_does_not_touch_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, FAULTLAB_NOTIFY_STATE_DIR=tmp)
            proc = subprocess.run(
                [sys.executable, str(NOTIFY), "--help"],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(os.listdir(tmp), [])
