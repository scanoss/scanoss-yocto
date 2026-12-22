"""Reading a recipe's scan: which components its files match, and in what share."""

import sys
from collections import Counter, defaultdict

from .purl import split_purl
from .util import read_json

CONFIRM_SHARE = 0.5  # a component "explains" a recipe when it matches at least half of its files
# Directories that hold other projects' code a recipe bundles (Rust crates under cargo_home/, npm
# packages, vendored libraries). Their files are left out when checking which component a recipe is
# (their matches are those other projects), but still listed as code from other components.
VENDORED_DIRS = frozenset(
    'cargo_home vendor vendored _vendor node_modules third_party third-party thirdparty 3rdparty external'.split()
)


def read_scan(path):
    """What the scan of one recipe found: {'files': scanned files, 'components': files per
    component (each file counts for its first match), 'own_files' and 'own_components': the same
    without the files under vendored-dependency directories (VENDORED_DIRS), 'declared': {component:
    licenses it declares, with file counts}, 'evidence': files per (license, where the scan saw it)}."""
    rec = {'files': 0, 'components': Counter(), 'own_files': 0, 'own_components': Counter(),
           'declared': defaultdict(Counter), 'evidence': Counter()}  # fmt: skip
    results = read_json(path)
    if not isinstance(results, dict):
        sys.exit(f'{path} is not a scanoss-py results file')
    for file_path, matches in results.items():
        vendored = is_vendored(file_path)
        rec['files'] += 1
        rec['own_files'] += not vendored
        m = first_match(matches)
        if not m:
            continue
        component = split_purl(m['purl'][0])[0]
        rec['components'][component] += 1
        if not vendored:
            rec['own_components'][component] += 1
        for lic in {(x['name'], x.get('source') or 'unknown') for x in m.get('licenses') or [] if x.get('name')}:
            rec['evidence'][lic] += 1
            if lic[1] == 'component_declared':
                rec['declared'][component][lic[0]] += 1
    return rec


def is_vendored(file_path):
    """True when a scanned file is under a vendored-dependency directory (cargo_home/, vendor/, ...)."""
    return any(part.lower() in VENDORED_DIRS for part in file_path.split('/')[:-1])


def first_match(matches):
    """The first real match of a scanned file (a file or snippet match with a PURL), or None."""
    for m in matches or []:
        if isinstance(m, dict) and m.get('id') not in (None, 'none') and m.get('purl'):
            return m
    return None


def top(counter, k=5):
    """The k most frequent entries of a Counter, ties in alphabetical order (always the same)."""
    return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))[:k]


def dominant(rec):
    """(component, files) of the component that matches most files of a recipe, or (None, 0)."""
    return (top(rec['components'], 1) or [(None, 0)])[0]


def component_share(rec, component):
    """(files the component matches, files) in a recipe's scan, for checking what the recipe is.
    Files under vendored-dependency directories are left out (a Python package with Rust code can
    ship more files of crates than of its own), unless counting them gives the component a higher
    share: a project whose own code lives in a directory named like one (openssl's external/perl).
    (0, 0) when every file is vendored: there is nothing of the recipe's own to check."""
    if not rec['own_files']:
        return 0, 0
    own = (rec['own_components'].get(component, 0), rec['own_files'])
    every = (rec['components'].get(component, 0), rec['files'])
    return every if every[0] / every[1] > own[0] / own[1] else own


def other_components(rec, own_names):
    """[(component, files)] found in a recipe's scan that are not the recipe itself, most files
    first. A component is the recipe itself when its name (the last part of its PURL) is one of
    own_names: the recipe's name and its identified component's, so mirrors and forks named the
    same do not count as other projects."""
    own = {n.lower() for n in own_names if n}
    return [(c, n) for c, n in top(rec['components'], None) if c.rsplit('/', 1)[-1] not in own]
