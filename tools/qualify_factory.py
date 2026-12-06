#!/usr/bin/env python3
"""Offline independent M6 factory release builds; no installation/publication."""
import argparse
from pathlib import Path
from qualify_bootstrap import qualify
if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument('--output',type=Path,required=True);p.add_argument('--release-id',required=True)
    a=p.parse_args();qualify(a.source,a.output,a.release_id,factory=True)
