"""The SBOM: its packages, relationships and annotations, and writing it as SPDX 2.2 JSON."""

from __future__ import annotations

import re
import uuid
from typing import Literal, Mapping, Tuple
from urllib.parse import quote

from .expressions import declared_expression, define_ref, scanoss_ref, valid_expression
from .locations import clean_location, git_commit, main_download, public_location
from .model import (
    Candidate,
    ExternalRef,
    ExtractedLicenses,
    Image,
    Json,
    Level,
    Relationship,
    SbomPackages,
    SpdxPackage,
    YoctoPackage,
)
from .purl import purl_type, split_purl
from .util import warn, write_json

LICENSE_FIELDS: Tuple[Literal['licenseDeclared', 'licenseConcluded'], ...] = ('licenseDeclared', 'licenseConcluded')
TEXT_FIELDS: Tuple[Literal['homepage', 'summary', 'description'], ...] = ('homepage', 'summary', 'description')


def start_sbom(image: Image, shipped: set[str], build_only: set[str]) -> tuple[SbomPackages, list[Relationship]]:
    """The SBOM's packages ({SPDXID: package}: the image, what is installed, the recipes) and its
    relationships, as Yocto states them."""
    packages, extracted = image.packages, image.extracted
    out = {image.id: out_package(packages[image.id], extracted)}
    missing = [sid for sid in image.installed if sid not in packages]
    if missing:
        warn(f'{len(missing)} installed packages have no document in the SPDX archive and are left out')
    for sid in image.installed + sorted(shipped | build_only):
        if sid in packages:
            out[sid] = out_package(packages[sid], extracted)
            if sid in build_only:
                out[sid]['comment'] = 'Build-time dependency; not installed in the image'

    def rel(a: str, kind: str, b: str) -> Relationship:
        return {'spdxElementId': a, 'relationshipType': kind, 'relatedSpdxElement': b}

    relationships = [rel('SPDXRef-DOCUMENT', 'DESCRIBES', image.id)]
    relationships += [rel(image.id, 'CONTAINS', p) for p in image.installed if p in out]
    relationships += [rel(p, 'GENERATED_FROM', r) for p, r in image.pkg_recipe.items() if p in out and r in out]
    for dep in dict.fromkeys(image.deps):  # in order, without duplicates
        if dep[0] in out and dep[2] in out:
            relationships.append(rel(*dep))
    return out, relationships


def out_package(entry: YoctoPackage, extracted: ExtractedLicenses) -> SpdxPackage:
    """A clean SPDX 2.2 package from a Yocto one. The PURL is added later (apply_identity)."""
    src = entry.spdx
    location = src.get('downloadLocation')
    main = main_download(entry)
    if entry.kind == 'recipe' and main is not None:
        location = entry.downloads[main]['downloadLocation']
    pkg: SpdxPackage = {
        'SPDXID': src['SPDXID'],
        'name': src['name'],
        'versionInfo': src.get('versionInfo', ''),
        'supplier': src.get('supplier', 'NOASSERTION'),
        'downloadLocation': clean_location(location),
        'filesAnalyzed': False,
        'licenseDeclared': declared_expression(src.get('licenseDeclared'), extracted),
        'licenseConcluded': 'NOASSERTION',
        'copyrightText': 'NOASSERTION',
    }
    for key in TEXT_FIELDS:
        text = (src.get(key) or '').strip()
        if text:
            pkg[key] = text
    cpes: list[ExternalRef] = [
        {**r, 'referenceType': r['referenceType'].rsplit('/', 1)[-1]}
        for r in src.get('externalRefs', [])
        if 'cpe' in r.get('referenceType', '')
    ]
    if cpes:
        pkg['externalRefs'] = cpes
    return pkg


def purl_ref(purl: str) -> ExternalRef:
    return {'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl', 'referenceLocator': purl}


def annotate(pkg: SpdxPackage, text: str, when: str) -> None:
    pkg.setdefault('annotations', []).append(
        {'annotator': 'Tool: SCANOSS', 'annotationType': 'OTHER', 'annotationDate': when, 'comment': text}
    )


def sbom_purl(entry: YoctoPackage, origin: Candidate | None = None, level: Level | None = None) -> str | None:
    """The PURL written to the SBOM for a recipe.
    - origin (the identified component, when the download URL confirms it): that component's PURL
      with the recipe's version (the component's own for '1.0+git…'; for level git-repo, the commit
      Yocto fetched). Also for types SCANOSS uses beyond the purl-spec registry (pkg:gitlab, pkg:gnu,
      pkg:sourceforge): the URL confirms the origin, and the type names where it is published.
    - otherwise pkg:generic/<recipe>@<version>?download_url=… (or vcs_url=…), from the recipe.
    None when there is neither an identification nor a download location."""
    version = entry.spdx.get('versionInfo') or ''
    if origin:
        # cpan names are case-sensitive; every other type is written in lower case
        base = origin['purl'].split('@')[0] if purl_type(origin['purl']) == 'cpan' else split_purl(origin['purl'])[0]
        if level == 'git-repo':
            i = main_download(entry)
            version = (git_commit(entry.downloads[i]['downloadLocation']) if i is not None else None) or version
        elif '+' in version and origin.get('version'):
            version = origin['version']
        return f'{base}@{quote(version, safe=".-_~")}' if version else base
    i = main_download(entry)
    location = public_location(entry.downloads[i]['downloadLocation']) if i is not None else None
    if not location and not origin:
        return None
    purl = f'pkg:generic/{quote(entry.spdx["name"].lower(), safe=".-_~")}'
    if version:
        purl += f'@{quote(version, safe=".-_~")}'
    return purl + (f'?{location[0]}={quote(location[1], safe=":/@.-_~")}' if location else '')


def inherit_recipe_licenses(out: SbomPackages, pkg_recipe: Mapping[str, str], now: str) -> None:
    """An installed package takes its recipe's licenseConcluded, unless it declares a different
    license than the recipe (libavahi-core7 is LGPL; its recipe is GPL AND LGPL)."""
    for p, r in pkg_recipe.items():
        if p in out and r in out and out[r]['licenseConcluded'] != 'NOASSERTION':
            if out[p]['licenseDeclared'] == out[r]['licenseDeclared']:
                out[p]['licenseConcluded'] = out[r]['licenseConcluded']
                annotate(out[p], f'License concluded from recipe {out[r]["name"]}', now)


def write_sbom(path: str, image: Image, out: SbomPackages, relationships: list[Relationship], now: str) -> None:
    packages, extracted = list(out.values()), image.extracted
    for pkg in packages:  # last line of defence: no invalid license expression reaches the output
        for key in LICENSE_FIELDS:
            if not valid_expression(pkg[key]):
                warn(f'{pkg["name"]}: invalid {key} {pkg[key]!r} replaced by a LicenseRef')
                pkg[key] = scanoss_ref(pkg[key], extracted)
    used = {
        ref
        for pkg in packages
        for key in LICENSE_FIELDS
        for ref in re.findall(r'LicenseRef-[A-Za-z0-9.-]+', pkg[key])
    }
    for ref in sorted(used - extracted.keys()):
        define_ref(ref, ref[len('LicenseRef-') :], f'{ref} (license text not available)', extracted)
    doc: Json = {
        'spdxVersion': 'SPDX-2.2',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': f'{image.name}-scanoss',
        'documentNamespace': f'https://scanoss.com/spdxdocs/{image.name}-{uuid.uuid4()}',
        'creationInfo': {'created': now, 'creators': ['Tool: scanoss-yocto', 'Organization: SCANOSS']},
        'packages': packages,
        'relationships': relationships,
    }
    if used:
        doc['hasExtractedLicensingInfos'] = [extracted[ref] for ref in sorted(used)]
    write_json(path, doc, indent=2)
