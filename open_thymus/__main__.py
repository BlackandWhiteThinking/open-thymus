#!/usr/bin/env python3
"""Allow `python -m open_thymus` as an alias for main.py."""
import sys
import runpy

if __name__ == "__main__":
    sys.argv[0] = "open_thymus"
    runpy.run_path("main.py", run_name="__main__")
