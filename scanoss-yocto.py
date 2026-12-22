#!/usr/bin/env python3
"""Entry point of scanoss-yocto: runs the scanoss_yocto package next to this file. See README.md."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

from scanoss_yocto.cli import main  # noqa: E402 (the path above must be set first)

if __name__ == '__main__':
    main()
