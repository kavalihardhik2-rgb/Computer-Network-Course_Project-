"""The original command-line simulation must keep working unchanged."""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_original_demo_all_scenarios_pass():
    out = subprocess.run([sys.executable, "demo.py"], cwd=ROOT, capture_output=True,
                         text=True, timeout=120).stdout
    summary = out.split("SUMMARY", 1)[1]
    assert summary.count("PASS") == 5 and "FAIL" not in summary
