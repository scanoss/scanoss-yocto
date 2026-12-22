"""Reading a recipe's scan: which components its files match, and in what share."""

from __future__ import annotations

from typing import Any, Iterable, Mapping, TypeVar

from .errors import ScanossYoctoError
from .model import Json, Scan
from .purl import split_purl
from .util import read_json

T = TypeVar('T')

CONFIRM_SHARE = 0.5  # a component "explains" a recipe when it matches at least half of its files
# Directories that hold other projects' code a recipe bundles (Rust crates under cargo_home/, npm
# packages, vendored libraries). Their files are left out when checking which component a recipe is
# (their matches are those other projects), but still listed as code from other components.
VENDORED_DIRS = frozenset(
    'cargo_home vendor vendored _vendor node_modules third_party third-party thirdparty 3rdparty external'.split()
)


def read_scan(path: str) -> Scan:
    """What the scan of one recipe found, from its results file."""
    scan = Scan()
    results = read_json(path)
    if not isinstance(results, dict):
        raise ScanossYoctoError(f'{path} is not a scanoss-py results file')
    for file_path, matches in results.items():
        vendored = is_vendored(file_path)
        scan.files += 1
        scan.own_files += not vendored
        m = first_match(matches)
        if not m:
            continue
        component = split_purl(m['purl'][0])[0]
        scan.components[component] += 1
        if not vendored:
            scan.own_components[component] += 1
        for lic in {(x['name'], x.get('source') or 'unknown') for x in m.get('licenses') or [] if x.get('name')}:
            scan.evidence[lic] += 1
            if lic[1] == 'component_declared':
                scan.declared[component][lic[0]] += 1
    return scan


def is_vendored(file_path: str) -> bool:
    """True when a scanned file is under a vendored-dependency directory (cargo_home/, vendor/, ...)."""
    return any(part.lower() in VENDORED_DIRS for part in file_path.split('/')[:-1])


def first_match(matches: Iterable[Any] | None) -> Json | None:
    """The first real match of a scanned file (a file or snippet match with a PURL), or None."""
    for m in matches or []:
        if isinstance(m, dict) and m.get('id') not in (None, 'none') and m.get('purl'):
            return m
    return None


def top(counter: Mapping[T, int], k: int | None = 5) -> list[tuple[T, int]]:
    """The k most frequent entries of a Counter (all of them for None), ties in alphabetical order (always the same)."""
    return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:k]


def dominant(scan: Scan) -> tuple[str | None, int]:
    """(component, files) of the component that matches most files of a recipe, or (None, 0)."""
    first = top(scan.components, 1)
    return first[0] if first else (None, 0)


def component_share(scan: Scan, component: str) -> tuple[int, int]:
    """(files the component matches, files) in a recipe's scan, for checking what the recipe is.
    Files under vendored-dependency directories are left out (a Python package with Rust code can
    ship more files of crates than of its own), unless counting them gives the component a higher
    share: a project whose own code lives in a directory named like one (openssl's external/perl).
    (0, 0) when every file is vendored: there is nothing of the recipe's own to check."""
    if not scan.own_files:
        return 0, 0
    own = (scan.own_components.get(component, 0), scan.own_files)
    every = (scan.components.get(component, 0), scan.files)
    return every if every[0] / every[1] > own[0] / own[1] else own


def other_components(scan: Scan, own_names: Iterable[str]) -> list[tuple[str, int]]:
    """[(component, files)] found in a recipe's scan that are not the recipe itself, most files
    first. A component is the recipe itself when its name (the last part of its PURL) is one of
    own_names: the recipe's name and its identified component's, so mirrors and forks named the
    same do not count as other projects."""
    own = {n.lower() for n in own_names if n}
    return [(c, n) for c, n in top(scan.components, None) if c.rsplit('/', 1)[-1] not in own]
