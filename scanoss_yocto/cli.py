"""The command line."""

import argparse
import os
import sys

from .api import DEFAULT_API_URL
from .run import run_all

DESCRIPTION = """
scanoss-yocto: one SPDX 2.2 SBOM of a Yocto image, enriched with SCANOSS data.

Input:  the SPDX archive a Yocto build writes (<image>.rootfs.spdx.tar.zst).
Output: one SPDX 2.2 JSON file with what is installed in the image, where each recipe has
        - a Package URL (PURL) and the component SCANOSS identifies it as,
        - licenseDeclared from Yocto (never changed) and licenseConcluded from SCANOSS,
        - with --sources, what a scan of its sources found (other projects' code, licenses).

What is sent to SCANOSS: the MD5 of each source file, the recipe name and version, and the
download URL (never its credentials; --hashes-only sends no URLs); with --sources, the
fingerprints and paths scanoss-py computes. Source files and their content are never sent.

Needs: Python 3.9+, zstd, SCANOSS_API_KEY in the environment, and scanoss-py (or scanoss-cli) for --sources.
"""


def main():
    args = parse_args()
    api_key = os.environ.get('SCANOSS_API_KEY') or sys.exit('SCANOSS_API_KEY is not set')
    api_url = (args.api_url or os.environ.get('SCANOSS_API_URL') or DEFAULT_API_URL).rstrip('/')
    run_all(args, api_url, api_key)


def parse_args():
    p = argparse.ArgumentParser(
        prog='scanoss-yocto.py', description=DESCRIPTION, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    add = p.add_argument
    add('spdx', help='<image>.rootfs.spdx.tar.zst, a .tar, or an extracted directory')
    add('--downloads', metavar='DIR', help='Yocto DL_DIR: source files found there are hashed')
    add('--sources', metavar='DIR',
        help="the recipes' sources, each scanned with scanoss-py: Yocto's recipe-<name>.tar.zst archives "
             '(tmp/deploy/spdx/.../recipes), or one directory per recipe')  # fmt: skip
    add('--tmp-dir', metavar='DIR',
        help='where a source archive is extracted while it is scanned (default: the system temporary directory)')  # fmt: skip
    add('--scan-dir', metavar='DIR', default='scanoss-scans',
        help='where scan results are kept and reused (default scanoss-scans)')  # fmt: skip
    add('--scanoss-py', metavar='CMD', default='scanoss-py',
        help='how to run scanoss-py (default scanoss-py; e.g. "uvx --from scanoss scanoss-py")')  # fmt: skip
    add('--scanner', choices=('scanoss-py', 'scanoss-cli'), default='scanoss-py',
        help='the scanner for --sources (default scanoss-py; scanoss-cli is faster, but does not follow the '
             'identified component when SCANOSS knows it as a mirror)')  # fmt: skip
    add('--scanoss-cli', metavar='CMD', default='scanoss-cli',
        help='how to run scanoss-cli, with --scanner scanoss-cli (default scanoss-cli)')  # fmt: skip
    add('--scan-kernel', action='store_true',
        help='with --sources, also scan the recipe that builds the Linux kernel (skipped by default: it is slow '
             'and its files match hundreds of kernel trees)')  # fmt: skip
    add('--hashes-only', action='store_true', help='send no download URLs, only file hashes')
    add('--api-url', help=f'SCANOSS API base URL (default $SCANOSS_API_URL or {DEFAULT_API_URL})')
    add('-o', '--output', default='sbom.spdx.json', help='output file (default sbom.spdx.json)')
    args = p.parse_args()
    for d in (args.downloads, args.sources, args.tmp_dir):
        if d and not os.path.isdir(d):
            sys.exit(f'{d} is not a directory')
    args.scanner_command = (args.scanoss_cli if args.scanner == 'scanoss-cli' else args.scanoss_py).split()
    return args
