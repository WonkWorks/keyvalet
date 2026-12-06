"""Run fresh enrollment through actual USB parser, firmware and persistence."""
from pathlib import Path
import os
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
# Reuse exactly the bootstrap production fixture and build command, enabling
# its independent fresh-state scenarios in both normal and recovery variants.
subprocess.run([sys.executable,str(ROOT/'tests/m6_bootstrap_usb_test.py')],
               env=dict(os.environ,KEYVALET_TEST_FRESH='1'),cwd=ROOT,check=True)
