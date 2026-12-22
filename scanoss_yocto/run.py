"""The whole run, step by step. Run holds what each step learns; the summary is printed from it."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .api import Api, resolve_sources
from .evidence import apply_evidence
from .identify import apply_identity, check_identity_scan, confirm_by_scan, identify
from .licenses import apply_licenses, apply_scan, note_other_components
from .model import (
    Candidate,
    Detected,
    Identification,
    Image,
    Json,
    Relationship,
    SbomPackages,
    Scan,
    SpdxPackage,
    Verdict,
    YoctoPackage,
)
from .sbom import annotate, inherit_recipe_licenses, start_sbom, write_sbom
from .scan_results import read_scan
from .scanner import Scanner, recipe_sources, scan_recipe, scan_recipes
from .sources import resolve_requests
from .summary import print_summary
from .util import elapsed, say, warn
from .yocto import classify_recipes, kernel_recipes, load_documents, read_yocto


@dataclass(frozen=True)
class Options:
    """What the user asked for (see cli.parse_args)."""

    spdx: str  # the Yocto SPDX: an archive or an extracted directory
    output: str
    scanner: Scanner
    downloads: str | None = None  # Yocto's DL_DIR
    sources: str | None = None  # the recipes' sources; None: nothing is scanned
    scan_kernel: bool = False
    hashes_only: bool = False


@dataclass
class Run:
    """Recipes and packages are keyed by their SPDXID everywhere."""

    options: Options
    api: Api
    now: str  # the date of every annotation

    # Step 1: the image
    image: Image = field(default_factory=Image)
    shipped: set[str] = field(default_factory=set)  # recipes with a package installed in the image
    build_only: set[str] = field(default_factory=set)
    recipes: dict[str, YoctoPackage] = field(default_factory=dict)  # shipped and build-only, as Yocto describes them
    out: SbomPackages = field(default_factory=dict)
    relationships: list[Relationship] = field(default_factory=list)

    # Step 2: what each recipe is
    idents: dict[str, Identification] = field(default_factory=dict)

    # Step 3: the source scans
    scans: dict[str, Scan] = field(default_factory=dict)
    failed: list[str] = field(default_factory=list)  # names of the recipes whose scan failed
    no_sources: list[str] = field(default_factory=list)  # names of those with nothing under --sources
    kernels: list[str] = field(default_factory=list)  # names of those skipped because they build the kernel
    flagged: list[str] = field(default_factory=list)  # recipes whose identification the scan does not support

    # Step 5: licenses
    concluded_by: dict[str, str] = field(default_factory=dict)  # where each licenseConcluded comes from
    detected: dict[str, Detected] = field(default_factory=dict)  # in root license files
    verdicts: dict[str, Verdict] = field(default_factory=dict)  # what the scans say of the licenses
    with_other_code: int = 0  # recipes with code from other components

    def identity(self, sid: str) -> Candidate | None:
        """The component a recipe was identified as, or None."""
        info = self.idents.get(sid)
        return info.identity if info else None


def run_all(options: Options, api: Api) -> None:
    run = Run(options, api, now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
    read_image(run)
    identify_recipes(run)
    scan_sources(run)
    check_identifications(run)
    for sid, entry in run.recipes.items():
        apply_identity(entry, run.out[sid], run.idents.get(sid), run.now)
    conclude_licenses(run)
    write_sbom(options.output, run.image, run.out, run.relationships, run.now)
    print_summary(run)


def read_image(run: Run) -> None:
    """1. Read the Yocto SPDX and start the SBOM: one package per installed package and per recipe."""
    run.image = read_yocto(load_documents(run.options.spdx))
    run.shipped, run.build_only = classify_recipes(run.image)
    run.out, run.relationships = start_sbom(run.image, run.shipped, run.build_only)
    run.recipes = {sid: run.image.packages[sid] for sid in run.shipped | run.build_only if sid in run.out}
    say(f'scanoss-yocto: {len(run.shipped)} recipes shipped in the image, {len(run.build_only)} build-only')
    if not any(r.downloads for r in run.recipes.values()):
        warn('this SPDX lists no source downloads; recipes cannot be identified')


def identify_recipes(run: Run) -> None:
    """2. Identify each recipe from its source file's hash and URL."""
    sources, refs = resolve_requests(run.recipes, run.options.downloads, send_urls=not run.options.hashes_only)
    resolved: dict[str, Json] = {}
    if sources:
        started = time.monotonic()
        say(f'Resolving {len(sources)} sources with SCANOSS ...')
        resolved = resolve_sources(sources, run.api)
        say(f'  done in {elapsed(started)}')
    run.idents = identify(run.recipes, resolved, refs)


def scan_sources(run: Run) -> None:
    """3. Scan each shipped recipe's sources. Build-only recipes are not scanned: they are not in the
    image, and some are huge (rustc, kernel headers). The kernel is not scanned unless asked
    (--scan-kernel): it is most of the scan time, and its files match hundreds of kernel trees, so
    the scan does not identify it."""
    options = run.options
    if not options.sources:
        return
    skipped = set() if options.scan_kernel else kernel_recipes(run.image) & run.shipped
    for sid in sorted(skipped):
        note = 'Source scan skipped: this recipe builds the Linux kernel; run with --scan-kernel to scan it'
        annotate(run.out[sid], note, run.now)
        run.kernels.append(run.recipes[sid].spdx['name'])
    to_scan = {sid: run.recipes[sid] for sid in run.shipped - skipped if sid in run.recipes}
    run.scans, run.failed, run.no_sources = scan_recipes(options.scanner, to_scan, run.idents, options.sources)


def check_identifications(run: Run) -> None:
    """The scan identifies recipes that were not, and questions those it does not support."""
    for sid, scan in run.scans.items():
        info, spdx = run.idents.get(sid), run.recipes[sid].spdx
        if info and not info.identity:
            identity = confirm_by_scan(info, scan, spdx['name'], spdx.get('versionInfo', ''))
            if identity:
                run.scans[sid] = scan_again_identified(spdx, identity, scan, run.options)
        elif check_identity_scan(run.out[sid], info, scan, run.now):
            run.flagged.append(sid)


def scan_again_identified(spdx: SpdxPackage, identity: Candidate, first_scan: Scan, options: Options) -> Scan:
    """A recipe identified by its own scan was scanned without knowing what it is. Scan it again
    telling the scanner the component: fewer files end up under forks and mirrors.
    Returns the new scan summary, or the first one if this scan fails."""
    name, version = spdx['name'], spdx.get('versionInfo', '')
    source = recipe_sources(options.sources, name, version) if options.sources else None
    if not source:
        return first_scan
    path, reused = scan_recipe(options.scanner, source, name, version, identity['purl'], tag='.identified')
    if not path:
        return first_scan
    say(f'  {name}: identified by its scan; scan with that component as context ' + ('reused' if reused else 'done'))
    return read_scan(path)


def conclude_licenses(run: Run) -> None:
    """5. Licenses: from SCANOSS for the identified component; the scan can only confirm Yocto's."""
    run.concluded_by = apply_licenses(run.out, run.idents, run.api, run.image.extracted, run.now)
    run.detected = apply_evidence(run.out, run.idents, run.api, run.now)
    for sid, scan in sorted(run.scans.items()):
        run.verdicts[sid] = apply_scan(run.out[sid], scan, run.now)
        if run.verdicts[sid].concluded:
            run.concluded_by[sid] = 'scan-confirmed'
        run.with_other_code += bool(note_other_components(run.out[sid], scan, run.identity(sid), run.now))
    inherit_recipe_licenses(run.out, run.image.pkg_recipe, run.now)
