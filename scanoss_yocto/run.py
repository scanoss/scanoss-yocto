"""The whole run, step by step. Run holds what each step learns; the summary is printed from it."""

import argparse
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .api import resolve_sources
from .evidence import apply_evidence
from .identify import apply_identity, check_identity_scan, confirm_by_scan, identify
from .licenses import apply_licenses, apply_scan, note_other_components
from .sbom import annotate, inherit_recipe_licenses, start_sbom, write_sbom
from .scan_results import read_scan
from .scanner import recipe_sources, scan_recipe, scan_recipes
from .sources import resolve_requests
from .summary import print_summary
from .util import elapsed, say, warn
from .yocto import classify_recipes, kernel_recipes, load_documents, read_yocto


@dataclass
class Run:
    """Recipes and packages are keyed by their SPDXID everywhere."""

    args: argparse.Namespace
    api_url: str
    api_key: str
    now: str  # the date of every annotation

    # Step 1: the image
    image: dict = field(default_factory=dict)  # see read_yocto
    shipped: set = field(default_factory=set)  # recipes with a package installed in the image
    build_only: set = field(default_factory=set)
    recipes: dict = field(default_factory=dict)  # shipped and build-only, as Yocto describes them
    out: dict = field(default_factory=dict)  # the SBOM's packages
    relationships: list = field(default_factory=list)

    # Step 2: what each recipe is (see identify)
    idents: dict = field(default_factory=dict)

    # Step 3: the source scans
    scans: dict = field(default_factory=dict)  # see read_scan
    failed: list = field(default_factory=list)  # names of the recipes whose scan failed
    no_sources: list = field(default_factory=list)  # names of those with nothing under --sources
    kernels: list = field(default_factory=list)  # names of those skipped because they build the kernel
    flagged: list = field(default_factory=list)  # recipes whose identification the scan does not support

    # Step 5: licenses
    concluded_by: dict = field(default_factory=dict)  # where each licenseConcluded comes from
    detected: dict = field(default_factory=dict)  # see apply_evidence
    verdicts: dict = field(default_factory=dict)  # see judge_scan
    with_other_code: int = 0  # recipes with code from other components


def run_all(args, api_url, api_key):
    run = Run(args, api_url, api_key, now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    read_image(run)
    identify_recipes(run)
    if args.sources:
        scan_sources(run)
        check_identifications(run)
    for sid, entry in run.recipes.items():
        apply_identity(entry, run.out[sid], run.idents.get(sid), run.now)
    conclude_licenses(run)
    write_sbom(args.output, run.image, run.out, run.relationships, run.now)
    print_summary(run)


def read_image(run):
    """1. Read the Yocto SPDX and start the SBOM: one package per installed package and per recipe."""
    run.image = read_yocto(load_documents(run.args.spdx))
    run.shipped, run.build_only = classify_recipes(run.image)
    run.out, run.relationships = start_sbom(run.image, run.shipped, run.build_only)
    run.recipes = {sid: run.image['packages'][sid] for sid in run.shipped | run.build_only if sid in run.out}
    say(f'scanoss-yocto: {len(run.shipped)} recipes shipped in the image, {len(run.build_only)} build-only')
    if not any(r['downloads'] for r in run.recipes.values()):
        warn('this SPDX lists no source downloads; recipes cannot be identified')


def identify_recipes(run):
    """2. Identify each recipe from its source file's hash and URL."""
    sources, meta = resolve_requests(run.recipes, run.args.downloads, send_urls=not run.args.hashes_only)
    resolved = {}
    if sources:
        started = time.monotonic()
        say(f'Resolving {len(sources)} sources with SCANOSS ...')
        resolved = resolve_sources(sources, run.api_url, run.api_key)
        say(f'  done in {elapsed(started)}')
    run.idents = identify(run.recipes, resolved, meta)


def scan_sources(run):
    """3. Scan each shipped recipe's sources. Build-only recipes are not scanned: they are not in the
    image, and some are huge (rustc, kernel headers). The kernel is not scanned unless asked
    (--scan-kernel): it is most of the scan time, and its files match hundreds of kernel trees, so
    the scan does not identify it."""
    args = run.args
    skipped = set() if args.scan_kernel else kernel_recipes(run.image) & run.shipped
    for sid in sorted(skipped):
        note = 'Source scan skipped: this recipe builds the Linux kernel; run with --scan-kernel to scan it'
        annotate(run.out[sid], note, run.now)
        run.kernels.append(run.recipes[sid]['spdx']['name'])
    to_scan = {sid: run.recipes[sid] for sid in run.shipped - skipped if sid in run.recipes}
    run.scans, run.failed, run.no_sources = scan_recipes(
        to_scan, run.idents, args.sources, args.scan_dir, args.scanner_command, args.tmp_dir, args.scanner
    )


def check_identifications(run):
    """The scan identifies recipes that were not, and questions those it does not support."""
    for sid, scan in run.scans.items():
        info, spdx = run.idents.get(sid), run.recipes[sid]['spdx']
        if info and not info.get('identity'):
            if confirm_by_scan(info, scan, spdx['name'], spdx.get('versionInfo', '')):
                run.scans[sid] = scan_again_identified(spdx, info['identity'], scan, run.args)
        elif check_identity_scan(run.out[sid], info, scan, run.now):
            run.flagged.append(sid)


def scan_again_identified(spdx, identity, first_scan, args):
    """A recipe identified by its own scan was scanned without knowing what it is. Scan it again
    telling the scanner the component: fewer files end up under forks and mirrors.
    Returns the new scan summary, or the first one if this scan fails."""
    name, version = spdx['name'], spdx.get('versionInfo', '')
    path, reused = scan_recipe(
        args.scanner_command, recipe_sources(args.sources, name, version), args.scan_dir, name, version,
        identity['purl'], tag='.identified', tmp_dir=args.tmp_dir, scanner=args.scanner,
    )  # fmt: skip
    if not path:
        return first_scan
    say(f'  {name}: identified by its scan; scan with that component as context ' + ('reused' if reused else 'done'))
    return read_scan(path)


def conclude_licenses(run):
    """5. Licenses: from SCANOSS for the identified component; the scan can only confirm Yocto's."""
    api = run.api_url, run.api_key
    run.concluded_by = apply_licenses(run.out, run.idents, *api, run.image['extracted'], run.now)
    run.detected = apply_evidence(run.out, run.idents, *api, run.now)
    for sid, scan in sorted(run.scans.items()):
        run.verdicts[sid] = apply_scan(run.out[sid], scan, run.now)
        if run.verdicts[sid]['concluded']:
            run.concluded_by[sid] = 'scan-confirmed'
        identity = (run.idents.get(sid) or {}).get('identity')
        run.with_other_code += bool(note_other_components(run.out[sid], scan, identity, run.now))
    inherit_recipe_licenses(run.out, run.image['pkg_recipe'], run.now)
