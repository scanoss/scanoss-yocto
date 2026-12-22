"""Licenses SCANOSS detected in the license files at a release's root. Annotations only."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable, Mapping

from .api import Api, fetch_evidence
from .copyleft import uncovered_copyleft
from .expressions import NO_LICENSE, families, license_ids_of
from .model import Detected, Identification, Json, LicenseFile, SbomPackages
from .purl import part_of
from .sbom import annotate

# A release's own license files at its root: what they say is read as the license the project
# declares. NOTICE files are read too, and reported as notices. A name with one of the markers is
# about something else (LICENSE-BUILDTOOLS in libffi: the license of its build tools; THIRD-PARTY-…).
ROOT_LICENSE_FILE = re.compile(r'(licen[cs]e|copying|copyright)', re.IGNORECASE)
ROOT_NOTICE_FILE = re.compile(r'notice', re.IGNORECASE)
NOT_OWN_LICENSE_MARKERS = ('THIRD', 'TOOL', 'VENDOR', 'BUNDLE', 'DEPEND', 'EXTERNAL', 'TEST')


def root_license_files(item: Json | None) -> list[LicenseFile]:
    """The license and notice files at the root of a release, from one /v3/license/evidence answer.
    A file is at the root at
    depth 0, or at depth 1 inside the directory that holds every file (zlib-1.3.1/LICENSE). Files
    named as tooling or third-party (NOT_OWN_LICENSE_MARKERS) are left out. Each license is listed
    once, with every detector that found it."""
    files = [f for f in (item or {}).get('files') or [] if isinstance(f, dict) and f.get('file')]
    tops = {f['file'].split('/')[0] for f in files}
    release_dir = tops.pop() if len(tops) == 1 and all('/' in f['file'] for f in files) else None
    found = []
    for f in files:
        parts = f['file'].split('/')
        if len(parts) == 1 or (len(parts) == 2 and parts[0] == release_dir):
            name = parts[-1]
        else:
            continue
        if any(marker in name.upper() for marker in NOT_OWN_LICENSE_MARKERS):
            continue
        if ROOT_LICENSE_FILE.match(name):
            kind = 'license file'
        elif ROOT_NOTICE_FILE.match(name):
            kind = 'notice file'
        else:
            continue
        detectors: defaultdict[str, set[str]] = defaultdict(set)
        for d in f.get('detections') or []:
            if isinstance(d, dict) and d.get('license_id'):
                detectors[d['license_id']].add(d.get('detector') or 'unknown')
        if detectors:
            licenses = {lic: sorted(names) for lic, names in sorted(detectors.items())}
            found.append(LicenseFile(f['file'], kind, licenses))
    return sorted(found)


def major_version(version: str | None) -> int | None:
    """The major number of a dotted version ('4.14.2' -> 4, 'v2.3' -> 2), or None for a label that
    is not one (a commit, a branch, a patch name)."""
    m = re.fullmatch(r'v?(\d+)\.\d+(?:[.+~-][\w.+~-]*)?', version or '')
    return int(m.group(1)) if m else None


def closest_version_usable(asked: str, answered: str) -> bool:
    """True when the evidence of another version can stand for the recipe's: both are versions and
    share the major number. Across a major version a project may have changed its license."""
    major = major_version(asked)
    return major is not None and major == major_version(answered)


def apply_evidence(
    out: SbomPackages, idents: Mapping[str, Identification], api: Api, now: str
) -> dict[str, Detected]:
    """Annotate each identified recipe with the licenses SCANOSS detected in the license files at
    the root of its release: what the project itself says, as evidence. Never written to
    licenseDeclared or licenseConcluded. Asked for the identity in the recipe's version; when
    SCANOSS has only another version of the same major number, that version's files are used and
    the annotation names it. Returns what was detected, by recipe SPDXID."""
    wanted = {sid: (info.identity['purl'], info.identity['version']) for sid, info in idents.items()
              if info.identity and info.identity.get('version')}  # fmt: skip
    answers = fetch_evidence(wanted.values(), api) if wanted else {}
    found: dict[str, Detected] = {}
    for sid, (purl, version) in sorted(wanted.items()):
        item = answers.get((purl, version))
        answered = (item or {}).get('version') or ''
        if not item or not (answered == version or closest_version_usable(version, answered)):
            continue  # NO_INFO, or a version too far from the recipe's
        other = answered if answered != version else None
        of = f' of version {other} (SCANOSS has no evidence for {version}; it is the closest version it has)' if other else ''
        project = part_of(out[sid]['name'], purl)
        whole = f' of {project}, the project this recipe builds one part of' if project else ''
        files = root_license_files(item)
        for file, kind, licenses in files:
            listed = ', '.join(f'{lic} ({", ".join(detectors)})' for lic, detectors in licenses.items())
            annotate(out[sid], f'Detected by SCANOSS in the root {kind} {file}{whole}{of}: {listed}', now)
        if files and not project:  # a project's license files do not speak for one of its parts
            found[sid] = Detected(files, other)
    return found


def detected_differs(declared: str, files: Iterable[LicenseFile]) -> str | None:
    """The copyleft licenses the license files at a recipe's root add to its declared license, as
    'license in file' text, or None. A license is listed when it is an uncovered copyleft
    (uncovered_copyleft(): GPL-3.0 in a GPL-2.0-only recipe, GPL in an LGPL one, MPL in an ISC one)
    and two detectors found its family in that file: one detector alone often reads a license's
    mention as the license (the GPL named in an LGPL text, the 'GPL-compatible' table of the PSF
    license). Notice files are not compared: they often list other projects' licenses."""
    if declared in NO_LICENSE:
        return None
    outside = []
    for file, kind, licenses in files:
        if kind != 'license file':
            continue
        detectors: defaultdict[str, set[str]] = defaultdict(set)  # family -> detectors that found it in this file
        for lic, found_by in licenses.items():
            for f in families(lic):
                detectors[f].update(found_by)
        for lic in licenses:
            if any(uncovered_copyleft(declared, t) and all(len(detectors[f]) >= 2 for f in families(t))
                   for t in license_ids_of(lic)):  # fmt: skip
                outside.append(f'{lic} in {file}')
    return '; '.join(outside) or None
