"""What the run found, printed at the end: counts first, then the lists to review."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING, Iterable

from .copyleft import uncovered_copyleft
from .evidence import detected_differs
from .expressions import NO_LICENSE, families, license_ids_of
from .model import Detected, Level
from .purl import split_purl
from .scan_results import component_share, dominant, top
from .util import say

if TYPE_CHECKING:
    from .run import Run  # run.py imports this module

LEVEL_TEXT: dict[Level, str] = {
    'file+url': 'file hash and download URL',
    'url': 'download URL',
    'git-repo': 'git repository URL',
    'file': 'file hash and recipe name',
    'scan': 'source scan',
}


def print_summary(run: Run) -> None:
    shipped = [sid for sid in run.shipped if sid in run.recipes]
    # A recipe with nothing to look up (no download, or only ssh / file URLs) is not in idents at all
    no_source = [sid for sid in shipped if sid not in run.idents]
    unconfirmed = [sid for sid in shipped if sid in run.idents and not run.idents[sid].identity]

    say()
    say('Summary')
    print_image(run, shipped)
    print_identification(run, shipped, unconfirmed, no_source)
    print_licenses(run, shipped)
    if run.options.sources:
        print_scan(run)

    print_names('Scan failed, run again to retry', run.failed)
    print_names('Kernel not scanned; --scan-kernel scans it', run.kernels)
    print_lines('What the patches add to the kernel (details in its annotations)', [patched_kernel(run, sid) for sid in run.kernel_patches])
    print_lines('Kernel patches not checked', run.kernel_unchecked)
    print_lines('Check these identifications (the scan does not support them)', [doubt(run, sid) for sid in run.flagged])
    print_license_differences(run, shipped)
    print_unconfirmed(run, unconfirmed)
    print_names('No source to look up: own code, configuration, packagegroups, private URLs', recipe_names(run, no_source))
    say()
    say(f'SBOM written to {run.options.output}')


# ---------------------------------------------------------------- counts


def print_image(run: Run, shipped: list[str]) -> None:
    say('  In the image')
    row('Installed packages', sum(1 for p in run.image.installed if p in run.out))
    row('Recipes they come from', len(shipped))
    row('Build-only recipes (not shipped)', len(run.build_only))


def print_identification(run: Run, shipped: list[str], unconfirmed: list[str], no_source: list[str]) -> None:
    levels = Counter(run.idents[sid].level for sid in shipped if sid in run.idents)
    say()
    say(f'  Identification of the {len(shipped)} recipes')
    row('Identified by SCANOSS', len(shipped) - len(unconfirmed) - len(no_source))
    for level, text in LEVEL_TEXT.items():
        if levels[level]:
            row(text, levels[level], 6)
    row('No single component confirmed', len(unconfirmed))
    row('No source to look up', len(no_source))


def print_licenses(run: Run, shipped: list[str]) -> None:
    concluded = Counter(run.concluded_by.get(sid, 'none') for sid in shipped)
    detected = [run.detected[sid] for sid in shipped if sid in run.detected]
    say()
    say(f'  licenseConcluded of the {len(shipped)} recipes')
    row('from SCANOSS license data', sum(n for by, n in concluded.items() if by.startswith('license API')))
    if run.options.sources:
        row('declared license, confirmed by scan', concluded['scan-confirmed'])
    row('not set (declared license only)', concluded['none'])
    say()
    say(f'  Root license files of the {len(shipped)} recipes (SCANOSS evidence; annotations only)')
    row('with licenses detected', len(detected))
    row('  of them from the closest version', sum(bool(d.version) for d in detected))


def print_scan(run: Run) -> None:
    say()
    say('  Source scan')
    row('Recipes scanned', len(run.scans))
    row('scan confirms the license', sum(v.status == 'confirmed' for v in run.verdicts.values()), 6)
    row('scan finds other licenses', sum(bool(v.outside) for v in run.verdicts.values()), 6)
    row('with code from other components', run.with_other_code, 6)
    row('No sources under --sources', len(run.no_sources))
    if run.kernels:
        row('Kernel, not scanned (--scan-kernel)', len(run.kernels))


# ---------------------------------------------------------------- lists to review


def doubt(run: Run, sid: str) -> str:
    """An identification the scan does not support: what was identified, and what the scan points to."""
    scan, identity = run.scans[sid], run.identity(sid)
    purl = split_purl(identity['purl'])[0] if identity else ''
    n, m = component_share(scan, purl)
    counted = scan.components if m == scan.files else scan.own_components
    others = [(c, k) for c, k in top(counted, None) if c != purl]
    line = f'{name_of(run, sid)}: identified as {purl} ({n} of {m} files)'
    return line + (f'; the scan points to {others[0][0]} ({others[0][1]} files)' if others else '')


def patched_kernel(run: Run, sid: str) -> str:
    changes = run.kernel_patches[sid]
    line = f'{name_of(run, sid)}: {len(changes.new)} new files, {len(changes.modified)} modified'
    known = ', '.join(f'{component} ({len(parts)})' for component, parts in list(changes.found.items())[:5])
    return line + (f'; code from {known}' if known else '')


def print_license_differences(run: Run, shipped: list[str]) -> None:
    adds_copyleft: list[str] = []
    other: list[str] = []
    form_only: list[str] = []
    for pkg in (run.out[sid] for sid in shipped):
        declared, concluded = pkg['licenseDeclared'], pkg['licenseConcluded']
        if declared in NO_LICENSE or concluded in ('NOASSERTION', declared):
            continue
        if families(concluded) <= families(declared):
            # Every license SCANOSS gives is, by family, in the declared one: only the -only / -or-later
            # form differs (GPL-2.0 against GPL-2.0-or-later), or SCANOSS names part of the declared licenses
            group = form_only
        elif any(uncovered_copyleft(declared, lic) for lic in license_ids_of(concluded)):
            group = adds_copyleft
        else:
            group = other
        group.append(f'{pkg["name"]}: declared {declared}; SCANOSS {concluded}')
    print_lines('SCANOSS license adds a copyleft the declared one does not cover', adds_copyleft)
    print_lines('SCANOSS license differs from the declared one (other licenses)', other)
    print_lines('SCANOSS license differs only in form (-only / -or-later) or names part of the declared one', form_only)

    in_files = []
    for sid in shipped:
        files, version = run.detected.get(sid, Detected([], None))
        declared = run.out[sid]['licenseDeclared']
        added = detected_differs(declared, files)
        if added:
            in_files.append(
                f'{run.out[sid]["name"]}: declared {declared}; detected {added}' + (f' (version {version})' if version else '')
            )
    print_lines('Detected copyleft license not in the declared one (root license files)', in_files)


def print_unconfirmed(run: Run, unconfirmed: list[str]) -> None:
    matched = [sid for sid in unconfirmed if sid in run.scans and run.scans[sid].components]
    spread = []
    for sid in matched:
        scan = run.scans[sid]
        component, n = dominant(scan)
        spread.append(f'{name_of(run, sid)}: {len(scan.components)} components; most files in {component} ({n} of {scan.files})')
    print_lines("No single component confirmed: matches were found, but none could be confirmed as the recipe's origin", spread)
    hint = '' if run.options.sources else '; scan the sources (--sources) to look further'
    print_names(
        f'No single component confirmed: not found by file hash or URL{hint}',
        recipe_names(run, [sid for sid in unconfirmed if sid not in matched]),
    )


# ---------------------------------------------------------------- layout


def name_of(run: Run, sid: str) -> str:
    return run.recipes[sid].spdx['name']


def recipe_names(run: Run, sids: Iterable[str]) -> list[str]:
    return [name_of(run, sid) for sid in sids]


def row(label: str, value: int, indent: int = 4) -> None:
    say(f'{" " * indent}{label:<{40 - indent}}{value:>5}')


def print_lines(title: str, lines: list[str]) -> None:
    if lines:
        say()
        say(f'{title} ({len(lines)}):')
        for line in sorted(lines):
            say(f'  {line}')


def print_names(title: str, names: list[str]) -> None:
    """The names, comma separated, in lines of up to 98 characters."""
    if not names:
        return
    say()
    say(f'{title} ({len(names)}):')
    line = ' '
    for name in sorted(names):
        if len(line) + len(name) > 98:
            say(line.rstrip(','))
            line = ' '
        line += f' {name},'
    say(line.rstrip(','))
