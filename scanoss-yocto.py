#!/usr/bin/env python3
"""
scanoss-yocto: one SPDX 2.2 SBOM of a Yocto image, enriched with SCANOSS data.

Input:  the SPDX archive a Yocto build writes (<image>.rootfs.spdx.tar.zst).
Output: one SPDX 2.2 JSON file with what is installed in the image, where each recipe has
        - a Package URL (PURL) and the component SCANOSS identifies it as,
        - licenseDeclared from Yocto (never changed) and licenseConcluded from SCANOSS,
        - with --sources, what a scan of its sources found (other projects' code, licenses).

The steps, in the order main() runs them:
  1. Read the Yocto SPDX: installed packages, their recipes, dependencies.
  2. Identify each recipe: hash its source file, ask SCANOSS which component that file is.
  3. Scan each recipe's sources with scanoss-py (optional, --sources).
  4. Write the identification into the SBOM (PURL and annotations).
  5. Licenses: ask SCANOSS for the identified component's licenses.
  6. Write the SBOM and print a summary.

What is sent to SCANOSS: the MD5 of each source file, the recipe name and version, and the
download URL (never its credentials; --hashes-only sends no URLs); with --sources, the
fingerprints and paths scanoss-py computes. Source files and their content are never sent.

Usage: scanoss-yocto.py IMAGE.spdx.tar.zst [--downloads DL_DIR] [--sources DIR] [-o sbom.spdx.json]
Needs: Python 3.9+, zstd, SCANOSS_API_KEY in the environment, and scanoss-py (or scanoss-cli) for --sources.
"""

import argparse
import contextlib
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import quote, urlparse, urlunparse

# ================================================================ settings

DEFAULT_API_URL = 'https://api.scanoss.com'
RESOLVE_PATH = '/v3/components/resolve'  # source file hash / URL -> candidate components
LICENSES_PATH = '/v3/licenses'  # component + version -> licenses
RESOLVE_BATCH = 500  # sources per resolve request (the service's limit)
RESOLVE_MAX_CANDIDATES = 20
LICENSES_BATCH = 200
EVIDENCE_PATH = '/v3/license/evidence'  # component + version -> licenses detected in each of its files
# When SCANOSS has no evidence for the version asked, it answers with the closest version it has
# (show_closest_lt) and, for a package (pypi, npm), with its source repository (show_related_results).
EVIDENCE_SEARCH = {'on_version_not_found': 'show_closest_lt', 'show_related_results': True}
EVIDENCE_BATCH = 20  # components per request: the answer lists every file with a license, it can be large


# How a recipe was identified. The first two confirm where the source comes from, so the
# component's PURL is written to the SBOM; for the others the PURL is built from the recipe.
LEVELS = {
    'file+url': 'the source file and its download URL both match it',
    'url': 'its download URL names it and it has the recipe version (no file hash match)',
    'git-repo': 'its git download URL names this repository; SCANOSS does not know the recipe version or commit (the '
    'knowledge base keeps releases by tag), so the version written is the commit Yocto fetched',
    'file': 'the source file matches it, with the recipe name; origin not confirmed (the KB may know this '
    'file under a mirror or a redistribution, and its version label may differ)',
    'scan': 'the source scan matched it in most files (the source file and URL alone did not identify it)',
}
ORIGIN_LEVELS = ('file+url', 'url', 'git-repo')
HASH_MATCHES = ('md5', 'crc64')  # resolve candidates found by the file's hash: the same file
URL_MATCHES = ('url_rule', 'commit')  # resolve candidates derived from the download URL
CONFIRM_SHARE = 0.5  # a component "explains" a recipe when it matches at least half of its files
# A component the resolve API did not propose is accepted from the scan alone (level 'scan') when it
# matches at least this share of at least this many files (vendored files aside) and is named like the
# recipe. In the builds measured, the right upstream projects the API did not propose were above 75%;
# what must stay out (a kernel, a repackaging of python3, a recipe split over forks) was below 35% or had
# 1-3 files (meta layers, collections that copy the project).
NOT_PROPOSED_SHARE = 0.7
NOT_PROPOSED_MIN_FILES = 10
# Packages only the recipe that builds the Linux kernel produces (linux-yocto, linux-raspberrypi, linux-imx...):
# kernel-<version>, kernel-image*, kernel-base, kernel-modules, kernel-vmlinux*. Not kernel-module-<name>:
# out-of-tree modules built by recipes of their own produce those too.
KERNEL_PACKAGE = re.compile(r'kernel-(\d|image|base$|modules$|vmlinux)')
# Directories that hold other projects' code a recipe bundles (Rust crates under cargo_home/, npm
# packages, vendored libraries). Their files are left out when checking which component a recipe is
# (their matches are those other projects), but still listed as code from other components.
VENDORED_DIRS = frozenset(
    'cargo_home vendor vendored _vendor node_modules third_party third-party thirdparty 3rdparty external'.split()
)

# License ids Yocto still writes that SPDX has replaced, and their current form
DEPRECATED_LICENSES = {
    'GPL-2.0-with-GCC-exception': 'GPL-2.0-only WITH GCC-exception-2.0',
    'GPL-3.0-with-GCC-exception': 'GPL-3.0-only WITH GCC-exception-3.1',
    'GPL-2.0-with-autoconf-exception': 'GPL-2.0-only WITH Autoconf-exception-2.0',
    'GPL-3.0-with-autoconf-exception': 'GPL-3.0-only WITH Autoconf-exception-3.0',
    'GPL-2.0-with-classpath-exception': 'GPL-2.0-only WITH Classpath-exception-2.0',
    'GPL-2.0-with-font-exception': 'GPL-2.0-only WITH Font-exception-2.0',
}
NO_LICENSE = {'NONE', 'NOASSERTION', 'CLOSED'}  # declared values that mean "nothing to confirm"
OPERATORS = ('AND', 'OR', 'WITH')
# A release's own license files at its root: what they say is read as the license the project
# declares. NOTICE files are read too, and reported as notices. A name with one of the markers is
# about something else (LICENSE-BUILDTOOLS in libffi: the license of its build tools; THIRD-PARTY-…).
ROOT_LICENSE_FILE = re.compile(r'(licen[cs]e|copying|copyright)', re.IGNORECASE)
ROOT_NOTICE_FILE = re.compile(r'notice', re.IGNORECASE)
NOT_OWN_LICENSE_MARKERS = ('THIRD', 'TOOL', 'VENDOR', 'BUNDLE', 'DEPEND', 'EXTERNAL', 'TEST')
HERE = os.path.dirname(os.path.abspath(__file__))


# ================================================================ main: the whole run, step by step


def main():
    args = parse_args()
    api_key = os.environ.get('SCANOSS_API_KEY') or sys.exit('SCANOSS_API_KEY is not set')
    api_url = (args.api_url or os.environ.get('SCANOSS_API_URL') or DEFAULT_API_URL).rstrip('/')
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    # 1. Read the Yocto SPDX and start the SBOM: one package per installed package and per recipe
    image = read_yocto(load_documents(args.spdx))
    shipped, build_only = classify_recipes(image)
    out, relationships = start_sbom(image, shipped, build_only)
    recipes = {sid: image['packages'][sid] for sid in shipped | build_only if sid in out}
    say(f'scanoss-yocto: {len(shipped)} recipes shipped in the image, {len(build_only)} build-only')
    if not any(r['downloads'] for r in recipes.values()):
        warn('this SPDX lists no source downloads; recipes cannot be identified')

    # 2. Identify each recipe from its source file's hash and URL
    sources, meta = resolve_requests(recipes, args.downloads, send_urls=not args.hashes_only)
    resolved = {}
    if sources:
        started = time.monotonic()
        say(f'Resolving {len(sources)} sources with SCANOSS ...')
        resolved = resolve_sources(sources, api_url, api_key)
        say(f'  done in {elapsed(started)}')
    idents = identify(recipes, resolved, meta)

    # 3. Scan each shipped recipe's sources; the scan confirms, completes or questions the identification.
    #    Build-only recipes are not scanned: they are not in the image, and some are huge (rustc, kernel headers)
    #    The kernel is not scanned unless asked (--scan-kernel): it is most of the scan time, and its files
    #    match hundreds of kernel trees, so the scan does not identify it
    scans, failed, no_dir, kernels = {}, [], [], []
    if args.sources:
        skipped = set() if args.scan_kernel else kernel_recipes(image) & shipped
        to_scan = {sid: recipes[sid] for sid in shipped - skipped if sid in recipes}
        for sid in sorted(skipped):
            note = 'Source scan skipped: this recipe builds the Linux kernel; run with --scan-kernel to scan it'
            annotate(out[sid], note, now)
            kernels.append(recipes[sid]['spdx']['name'])
        scans, failed, no_dir = scan_recipes(to_scan, idents, args.sources, args.scan_dir, scanner_command(args),
                                             args.tmp_dir, args.scanner)  # fmt: skip
    flagged = []
    for sid, rec in scans.items():
        info = idents.get(sid)
        if info and not info.get('identity'):
            if confirm_by_scan(info, rec, recipes[sid]['spdx']['name'], recipes[sid]['spdx'].get('versionInfo', '')):
                scans[sid] = scan_again_identified(recipes[sid]['spdx'], info['identity'], rec, args)
        elif check_identity_scan(out[sid], info, rec, now):
            flagged.append(sid)

    # 4. Write each recipe's PURL and how it was identified
    for sid, entry in recipes.items():
        apply_identity(entry, out[sid], idents.get(sid), now)

    # 5. Licenses: from SCANOSS for the identified component; the scan can only confirm Yocto's
    concluded_by = apply_licenses(out, idents, api_url, api_key, image['extracted'], now)
    detected = apply_evidence(out, idents, api_url, api_key, now)  # what the root license files say: annotations
    verdicts, with_other_code = {}, 0
    for sid, rec in sorted(scans.items()):
        verdicts[sid] = apply_scan(out[sid], rec, now)
        if verdicts[sid]['concluded']:
            concluded_by[sid] = 'scan-confirmed'
        with_other_code += bool(note_other_components(out[sid], rec, (idents.get(sid) or {}).get('identity'), now))
    inherit_recipe_licenses(out, image['pkg_recipe'], now)

    # 6. Write the SBOM and say what happened
    write_sbom(args.output, image, out, relationships, now)
    print_summary(args, image, out, recipes, shipped, build_only, idents, concluded_by, scans, verdicts,
                  with_other_code, flagged, failed, no_dir, kernels, detected)  # fmt: skip


def parse_args():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('spdx', help='<image>.rootfs.spdx.tar.zst, a .tar, or an extracted directory')
    p.add_argument('--downloads', metavar='DIR', help='Yocto DL_DIR: source files found there are hashed')
    p.add_argument('--sources', metavar='DIR',
                   help="the recipes' sources, each scanned with scanoss-py: Yocto's recipe-<name>.tar.zst archives "
                        '(tmp/deploy/spdx/.../recipes), or one directory per recipe')  # fmt: skip
    p.add_argument('--tmp-dir', metavar='DIR',
                   help='where a source archive is extracted while it is scanned (default: the system temporary directory)')  # fmt: skip
    p.add_argument('--scan-dir', metavar='DIR', default='scanoss-scans',
                   help='where scan results are kept and reused (default scanoss-scans)')  # fmt: skip
    p.add_argument('--scanoss-py', metavar='CMD', default='scanoss-py',
                   help='how to run scanoss-py (default scanoss-py; e.g. "uvx --from scanoss scanoss-py")')  # fmt: skip
    p.add_argument('--scanner', choices=('scanoss-py', 'scanoss-cli'), default='scanoss-py',
                   help='the scanner for --sources (default scanoss-py; scanoss-cli is faster, but does not follow the '
                        'identified component when SCANOSS knows it as a mirror)')  # fmt: skip
    p.add_argument('--scanoss-cli', metavar='CMD', default='scanoss-cli',
                   help='how to run scanoss-cli, with --scanner scanoss-cli (default scanoss-cli)')
    p.add_argument('--scan-kernel', action='store_true',
                   help='with --sources, also scan the recipe that builds the Linux kernel (skipped by default: it is slow '
                        'and its files match hundreds of kernel trees)')  # fmt: skip
    p.add_argument('--hashes-only', action='store_true', help='send no download URLs, only file hashes')
    p.add_argument('--api-url', help=f'SCANOSS API base URL (default $SCANOSS_API_URL or {DEFAULT_API_URL})')
    p.add_argument('-o', '--output', default='sbom.spdx.json', help='output file (default sbom.spdx.json)')
    args = p.parse_args()
    for d in (args.downloads, args.sources, args.tmp_dir):
        if d and not os.path.isdir(d):
            sys.exit(f'{d} is not a directory')
    if not LICENSE_IDS:
        warn('spdx-licenses.json not found next to the script; license ids are not validated')
    return args


def scanner_command(args):
    """The command that runs the chosen scanner (--scanner), as a list."""
    return (args.scanoss_cli if args.scanner == 'scanoss-cli' else args.scanoss_py).split()


# ================================================================ 1. read the Yocto SPDX


def load_documents(path):
    """Yield every *.spdx.json document from the archive (or from an extracted directory)."""
    if os.path.isdir(path):
        for name in sorted(os.listdir(path)):
            if name.endswith('.spdx.json'):
                with open(os.path.join(path, name), 'rb') as f:
                    yield json.load(f)
        return
    if not os.path.isfile(path):
        sys.exit(f'{path} not found')
    if path.endswith('.zst'):
        # realpath: Yocto's <image>.rootfs.spdx.tar.zst is a symlink to the dated file, and zstd skips symlinks
        archive = os.path.realpath(path)
        tar = tarfile.open(fileobj=io.BytesIO(run(['zstd', '-dc', archive], stdout=subprocess.PIPE).stdout))
    else:
        tar = tarfile.open(path)
    with tar:
        for member in tar:
            if member.isfile() and member.name.endswith('.spdx.json'):
                yield json.load(tar.extractfile(member))


def local_id(ref):
    """'DocumentRef-recipe-avahi:SPDXRef-Recipe-avahi' -> 'SPDXRef-Recipe-avahi'.
    Yocto writes ids like SPDXRef-Package-libstdc++6; SPDX 2.2 allows only [A-Za-z0-9.-]."""
    return re.sub(r'[^A-Za-z0-9.-]', '-', ref.split(':', 1)[-1])


def read_yocto(docs):
    """Index the Yocto SPDX documents. Returns a dict with:
    name, id      the image
    packages      {SPDXID: {'kind': 'image' | 'package' | 'recipe', 'spdx': the Yocto package,
                  'downloads': the recipe's source downloads, main one first}}
    installed     SPDXIDs of the packages the image CONTAINS
    pkg_recipe    {package SPDXID: SPDXID of the recipe it was GENERATED_FROM}
    deps          [(from, 'BUILD_DEPENDENCY_OF' | 'RUNTIME_DEPENDENCY_OF', to)]
    extracted     {LicenseRef id: its definition}, as Yocto declares them"""
    image = {'name': None, 'id': None, 'packages': {}, 'installed': [], 'pkg_recipe': {}, 'deps': [], 'extracted': {}}
    packages, deps = image['packages'], image['deps']
    for doc in docs:
        for lic in doc.get('hasExtractedLicensingInfos', []):
            image['extracted'].setdefault(lic['licenseId'], lic)
        name, rels = doc.get('name', ''), doc.get('relationships', [])

        if name.startswith('recipe-'):
            recipe = next((p for p in doc.get('packages', []) if p['SPDXID'].startswith('SPDXRef-Recipe-')), None)
            if not recipe:
                continue
            recipe['SPDXID'] = local_id(recipe['SPDXID'])
            downloads = [p for p in doc.get('packages', []) if p['SPDXID'].startswith('SPDXRef-Download-')]
            if not downloads and (recipe.get('downloadLocation') or 'NOASSERTION') != 'NOASSERTION':
                # Older Yocto (Honister): no download packages; the recipe carries its first SRC_URI entry
                downloads = [{'name': recipe['name'], 'downloadLocation': recipe['downloadLocation']}]
            packages[recipe['SPDXID']] = {'kind': 'recipe', 'spdx': recipe, 'downloads': downloads}
            deps += [
                (local_id(r['spdxElementId']), 'BUILD_DEPENDENCY_OF', local_id(r['relatedSpdxElement']))
                for r in rels
                if r['relationshipType'] == 'BUILD_DEPENDENCY_OF'
                and local_id(r['spdxElementId']).startswith('SPDXRef-Recipe-')
            ]
        elif name.startswith('runtime-'):
            deps += [
                (local_id(r['spdxElementId']), 'RUNTIME_DEPENDENCY_OF', local_id(r['relatedSpdxElement']))
                for r in rels
                if r['relationshipType'] == 'RUNTIME_DEPENDENCY_OF'
            ]
        elif any(r['relationshipType'] == 'CONTAINS' and r['spdxElementId'].startswith('SPDXRef-Image-') for r in rels):
            img = doc['packages'][0]
            img['SPDXID'] = local_id(img['SPDXID'])
            image['name'], image['id'] = doc['name'], img['SPDXID']
            packages[img['SPDXID']] = {'kind': 'image', 'spdx': img}
            image['installed'] = [local_id(r['relatedSpdxElement']) for r in rels if r['relationshipType'] == 'CONTAINS']
        else:  # the document of one binary package
            for p in doc.get('packages', []):
                if p['SPDXID'].startswith('SPDXRef-Package-'):
                    raw_id, p['SPDXID'] = p['SPDXID'], local_id(p['SPDXID'])
                    packages[p['SPDXID']] = {'kind': 'package', 'spdx': p}
                    for r in rels:
                        if r['relationshipType'] == 'GENERATED_FROM' and r['spdxElementId'] == raw_id:
                            image['pkg_recipe'][p['SPDXID']] = local_id(r['relatedSpdxElement'])
    if not image['id']:
        sys.exit('no image document found in the SPDX archive')
    return image


def kernel_recipes(image):
    """SPDXIDs of the recipes that build the Linux kernel: those that produce a package named like
    KERNEL_PACKAGE (kernel-6.6.23-imx-…, kernel-image-…, kernel-modules). A recipe that only
    produces kernel-module-<name> packages (an out-of-tree module) is not one."""
    return {
        recipe
        for pkg, recipe in image['pkg_recipe'].items()
        if pkg in image['packages'] and KERNEL_PACKAGE.match(image['packages'][pkg]['spdx']['name'])
    }


def is_host_tool(name):
    """Recipes that build tools for the build machine: never part of the image."""
    return name.endswith(('-native', '-cross', '-crosssdk')) or name.startswith(
        ('nativesdk-', 'gcc-cross', 'binutils-cross')
    )


def classify_recipes(image):
    """(shipped, build_only) recipe SPDXIDs. Shipped: at least one of its packages is installed.
    Build-only: a target recipe something shipped needs to build, directly or not, that installs
    nothing. Host tools are in neither."""
    packages = image['packages']
    shipped = {image['pkg_recipe'][p] for p in image['installed'] if p in image['pkg_recipe']}
    build_only, frontier = set(), set(shipped)
    while frontier:
        new = {
            a
            for a, kind, b in image['deps']
            if kind == 'BUILD_DEPENDENCY_OF' and b in frontier and a not in shipped
            and a in packages and packages[a]['kind'] == 'recipe' and not is_host_tool(packages[a]['spdx']['name'])
        }  # fmt: skip
        frontier = new - build_only
        build_only |= new
    return shipped, build_only


def start_sbom(image, shipped, build_only):
    """The SBOM's packages ({SPDXID: package}: the image, what is installed, the recipes) and its
    relationships, as Yocto states them."""
    packages, extracted = image['packages'], image['extracted']
    out = {image['id']: out_package(packages[image['id']], extracted)}
    missing = [sid for sid in image['installed'] if sid not in packages]
    if missing:
        warn(f'{len(missing)} installed packages have no document in the SPDX archive and are left out')
    for sid in image['installed'] + sorted(shipped | build_only):
        if sid in packages:
            out[sid] = out_package(packages[sid], extracted)
            if sid in build_only:
                out[sid]['comment'] = 'Build-time dependency; not installed in the image'

    def rel(a, kind, b):
        return {'spdxElementId': a, 'relationshipType': kind, 'relatedSpdxElement': b}

    relationships = [rel('SPDXRef-DOCUMENT', 'DESCRIBES', image['id'])]
    relationships += [rel(image['id'], 'CONTAINS', p) for p in image['installed'] if p in out]
    relationships += [rel(p, 'GENERATED_FROM', r) for p, r in image['pkg_recipe'].items() if p in out and r in out]
    for dep in dict.fromkeys(image['deps']):  # in order, without duplicates
        if dep[0] in out and dep[2] in out:
            relationships.append(rel(*dep))
    return out, relationships


def out_package(entry, extracted):
    """A clean SPDX 2.2 package from a Yocto one. The PURL is added later (apply_identity)."""
    src = entry['spdx']
    location = src.get('downloadLocation')
    if entry['kind'] == 'recipe' and main_download(entry) is not None:
        location = entry['downloads'][main_download(entry)]['downloadLocation']
    pkg = {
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
    for key in ('homepage', 'summary', 'description'):
        if (src.get(key) or '').strip():
            pkg[key] = src[key].strip()
    cpes = [
        {**r, 'referenceType': r['referenceType'].rsplit('/', 1)[-1]}
        for r in src.get('externalRefs', [])
        if 'cpe' in r.get('referenceType', '')
    ]
    if cpes:
        pkg['externalRefs'] = cpes
    return pkg


# ================================================================ 2. identify each recipe


def parse_location(location):
    """A Yocto download location ('git+https://host/repo;branch=main', 'crate://crates.io/a/1.0')
    -> (parsed URL, {param: value}, is_git), or None when it cannot be parsed."""
    prefixed = location.startswith(('git+', 'gitsm+'))
    url, *params = (location.split('+', 1)[1] if prefixed else location).split(';')
    try:
        u = urlparse(url)
        u.port  # noqa: B018 (raises ValueError on a malformed port)
    except ValueError:
        return None
    return u, dict(p.split('=', 1) for p in params if '=' in p), prefixed or u.scheme in ('git', 'gitsm')


def has_credentials(u):
    return bool(u.username or u.password or '@' in u.netloc)


def location_has_credentials(location):
    parsed = parse_location(location)
    return parsed is None or has_credentials(parsed[0])


def clean_location(location):
    """A download location as written to the SBOM: as Yocto gives it, without the ';param=value'
    suffixes of a raw SRC_URI entry; NOASSERTION when it is missing or carries credentials."""
    if not location or location_has_credentials(location):
        return 'NOASSERTION'
    return location.split(';')[0]


def main_download(entry):
    """Index of the download that identifies the recipe: the first one that is not a crate
    (Rust recipes list every crate they vendor after their own source)."""
    for i, d in enumerate(entry.get('downloads') or []):
        loc = d.get('downloadLocation') or ''
        if loc and loc != 'NOASSERTION' and not loc.startswith('crate://'):
            return i
    return None


def source_filename(location):
    """The file name of a download in the Yocto DL_DIR: ';downloadfilename=' if given,
    '<name>-<version>.crate' for crates, else the URL's last segment. None for git sources."""
    parsed = parse_location(location)
    if not parsed:
        return None
    u, params, is_git = parsed
    parts = [p for p in u.path.split('/') if p]
    if params.get('downloadfilename'):
        name = os.path.basename(params['downloadfilename'])
    elif u.scheme == 'crate':
        name = f'{parts[-2]}-{parts[-1]}.crate' if len(parts) >= 2 else ''
    elif is_git or u.scheme not in ('http', 'https', 'ftp', 'file'):
        name = ''
    else:
        name = parts[-1] if parts else ''
    return name if name not in ('', '.', '..') else None


def source_label(download):
    return source_filename(download.get('downloadLocation') or '') or download.get('name', 'source')


def spdx_checksum(download, algorithm):
    for c in download.get('checksums') or []:
        if c.get('algorithm') == algorithm and c.get('checksumValue'):
            return c['checksumValue'].lower()
    return None


def file_hashes(path):
    """(md5, sha256) of a file."""
    md5, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            md5.update(block)
            sha256.update(block)
    return md5.hexdigest(), sha256.hexdigest()


def source_md5(download, downloads_dir=None):
    """(MD5 or None, where it comes from) of one source: the file in the downloads directory,
    else the MD5 the Yocto SPDX records. A file whose SHA256 differs from the SPDX is ignored."""
    name = source_filename(download.get('downloadLocation') or '')
    path = os.path.join(downloads_dir, name) if downloads_dir and name else None
    if path and os.path.isfile(path):
        md5, sha256 = file_hashes(path)
        if spdx_checksum(download, 'SHA256') in (None, sha256):
            return md5, f'MD5 of {name}'
        warn(f'{name}: SHA256 differs from the Yocto SPDX; file ignored')
    md5 = spdx_checksum(download, 'MD5')
    return (md5, 'MD5 recorded in the Yocto SPDX') if md5 else (None, 'no file and no MD5')


def resolve_url_for(location):
    """The download URL as sent to SCANOSS, or None: http(s), git and crate URLs, never with
    credentials or a port, without ';params', query or fragment."""
    parsed = parse_location(location)
    if not parsed:
        return None
    u = parsed[0]
    if u.scheme not in ('http', 'https', 'crate', 'git') or has_credentials(u) or u.port is not None:
        return None
    clean = urlunparse((u.scheme, u.hostname, u.path, '', '', ''))
    return 'git+' + clean if location.startswith(('git+', 'gitsm+')) else clean


def source_hint(download, recipe):
    """(name, version) sent with a source: the crate's own for crate:// sources, else the recipe's."""
    parsed = parse_location(download.get('downloadLocation') or '')
    parts = [p for p in parsed[0].path.split('/') if p] if parsed else []
    if parsed and parsed[0].scheme == 'crate' and len(parts) >= 2:
        return parts[-2], parts[-1]
    return recipe.get('name', ''), recipe.get('versionInfo', '')


def resolve_requests(recipes, downloads_dir=None, send_urls=True):
    """What is sent to the resolve service: one source per download, with its MD5 and/or its URL
    (unless --hashes-only), name and version. Downloads with neither are not sent.
    Returns (sources, {source id: (recipe SPDXID, download index, where the MD5 comes from)})."""
    sources, meta = [], {}
    for sid in sorted(recipes):
        for i, d in enumerate(recipes[sid]['downloads']):
            md5, how = source_md5(d, downloads_dir)
            url = resolve_url_for(d.get('downloadLocation') or '') if send_urls else None
            if not md5 and not url:
                continue
            name, version = source_hint(d, recipes[sid]['spdx'])
            source = {'id': f's{len(sources) + 1}', 'md5': md5, 'url': url, 'name': name, 'version': version}
            sources.append({k: v for k, v in source.items() if v})
            meta[source['id']] = (sid, i, how if md5 else 'download URL')
    return sources, meta


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # a redirect becomes an HTTP error: the API key is never sent elsewhere


def post_json(endpoint, payload, api_key, timeout=120):
    headers = {'Content-Type': 'application/json', 'User-Agent': 'scanoss-yocto', 'x-api-key': api_key}
    request = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), headers=headers, method='POST')
    with urllib.request.build_opener(_NoRedirects()).open(request, timeout=timeout) as r:
        return json.load(r)


def api_post(endpoint, payload, api_key, optional=False):
    """POST to the SCANOSS API and return its JSON object; stop with a clear message otherwise.
    optional: for data the SBOM can do without, warn and return None instead of stopping."""
    try:
        answer = post_json(endpoint, payload, api_key)
        problem = None if isinstance(answer, dict) else f'unexpected answer from {endpoint}'
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            problem = f'SCANOSS refused the request (HTTP {e.code} at {endpoint}): check SCANOSS_API_KEY and its access'
        else:
            problem = f'SCANOSS answered HTTP {e.code} at {endpoint}'
            if not optional:
                problem += '; nothing was written, run again later'
    except (OSError, http.client.HTTPException) as e:
        problem = f'SCANOSS is not reachable at {endpoint}: {e}'
    except ValueError:
        problem = f'unexpected answer from {endpoint}'
    if problem and optional:
        warn(problem)
        return None
    if problem:
        sys.exit(problem)
    return answer


def resolve_sources(sources, api_url, api_key):
    """Ask SCANOSS which components the sources are. Returns {source id: result with candidates}."""
    out = {}
    for start in range(0, len(sources), RESOLVE_BATCH):
        payload = {'sources': sources[start : start + RESOLVE_BATCH], 'max_candidates': RESOLVE_MAX_CANDIDATES}
        for result in api_post(api_url + RESOLVE_PATH, payload, api_key).get('results') or []:
            if isinstance(result, dict) and result.get('id'):
                out[result['id']] = result
    return out


def candidates(result):
    return [c for c in (result or {}).get('candidates') or [] if isinstance(c, dict) and c.get('purl')]


def notes_of(c):
    return set(c.get('notes') or [])


def has_version(c):
    """True when SCANOSS knows a candidate in the recipe's version: the version matches (exactly, or
    approximately for '1.2+git…' versions) and the service did not say VERSION_NOT_FOUND. A candidate
    without it is the right project, but what SCANOSS knows about it (licenses) may be another version's."""
    return c.get('version_match') in ('exact', 'approximate') and 'VERSION_NOT_FOUND' not in notes_of(c)


def pick_identity(cands, git=False):
    """(candidate, level) when a source is identified safely, else (None, None).

    file+url: a candidate found by the file's hash that is also the one the download URL names.
    url:      a candidate derived from the URL that has the recipe's version, and is the package
              itself, not just the project that hosts it (PARENT_PROJECT).
    git-repo: for a git source only: the repository the URL names (URL rule, SOURCE_URL_MATCH, the
              recipe's name), even without the version: the KB keeps git releases by tag, rarely
              by commit, so most commits Yocto fetches are not known. Not a PARENT_PROJECT.
    file:     a candidate found by the file's hash with the recipe's name: the same file, but
              maybe filed under a mirror; exact version first, upstream before distro packages.
    The service's ranking is not trusted here: its first candidate can be a fork or a mirror."""
    for c in cands:
        if c.get('matched_by') in HASH_MATCHES and 'SOURCE_URL_MATCH' in notes_of(c):
            return c, 'file+url'
    for c in cands:
        if c.get('matched_by') in URL_MATCHES and has_version(c) and 'PARENT_PROJECT' not in notes_of(c):
            return c, 'url'
    for c in cands:
        repo = c.get('matched_by') == 'url_rule' and 'SOURCE_URL_MATCH' in notes_of(c) and c.get('name_match')
        if git and repo and 'PARENT_PROJECT' not in notes_of(c):
            return c, 'git-repo'
    same_file = [c for c in cands if c.get('matched_by') in HASH_MATCHES and c.get('name_match')]
    if same_file:
        # exact version first, then upstream before distribution packages, then the service's order
        rank = {id(c): (c.get('version_match') != 'exact', 'DISTRO_PACKAGE' in notes_of(c), i) for i, c in enumerate(cands)}
        return min(same_file, key=lambda c: rank[id(c)]), 'file'
    return None, None


def identify(recipes, resolved, meta):
    """The identification of each recipe, from the resolve answer for its main source.
    Returns {recipe SPDXID: {'identity': candidate or None, 'level', 'cands', 'result', 'how',
    'download', 'others'}}; others: [(source name, candidate)] for its other identified sources."""
    out = {}

    def info(sid):
        blank = {'identity': None, 'level': None, 'cands': [], 'result': None, 'how': '', 'download': None}
        return out.setdefault(sid, {**blank, 'others': []})

    for id_, (sid, i, how) in sorted(meta.items(), key=lambda kv: (kv[1][0], kv[1][1])):
        result = resolved.get(id_)
        cands = candidates(result)
        download = recipes[sid]['downloads'][i]
        parsed = parse_location(download.get('downloadLocation') or '')
        identity, level = pick_identity(cands, git=bool(parsed and parsed[2]))
        if i == main_download(recipes[sid]):
            info(sid).update(identity=identity, level=level, cands=cands, result=result, how=how, download=download)
        elif identity:
            info(sid)['others'].append((source_label(download), identity))
    return out


# ================================================================ 3. scan each recipe's sources


def recipe_sources(sources_dir, name, version):
    """Where a recipe's sources are under --sources, or None. Either a directory (<name>,
    <name>-<version>, <name>_<version>, each also with Yocto's 'recipe-' prefix, or the only
    directory named <name> plus some version), or the archive Yocto writes: recipe-<name>.tar.zst."""
    for d in (name, f'{name}-{version}', f'{name}_{version}'):
        for candidate in (d, f'recipe-{d}'):
            if os.path.isdir(os.path.join(sources_dir, candidate)):
                return os.path.join(sources_dir, candidate)
    archive = os.path.join(sources_dir, f'recipe-{name}.tar.zst')
    if os.path.isfile(archive):
        return archive
    found = [
        d
        for d in sorted(os.listdir(sources_dir))
        if re.sub(r'[-_]\d.*$', '', re.sub(r'^recipe-', '', d)) == name and os.path.isdir(os.path.join(sources_dir, d))
    ]
    return os.path.join(sources_dir, found[0]) if len(found) == 1 else None


def sources_digest(source):
    """A fingerprint of a recipe's sources, to notice when they change: the archive's SHA256, or
    every file's path and size of a directory."""
    if os.path.isfile(source):
        return 'archive ' + file_hashes(source)[1]
    digest = hashlib.sha256()
    for root, dirs, files in os.walk(source):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            size = os.path.getsize(path) if os.path.isfile(path) else 0
            digest.update(f'{os.path.relpath(path, source)}\t{size}\n'.encode())
    return digest.hexdigest()


@contextlib.contextmanager
def unpacked(source, tmp_dir=None):
    """The directory to scan: the source directory itself, or a Yocto source archive extracted
    into a temporary directory that is removed afterwards (one recipe on disk at a time)."""
    if os.path.isdir(source):
        yield source
        return
    work_dir = tempfile.mkdtemp(prefix='scanoss-yocto-', dir=tmp_dir)
    try:
        with subprocess.Popen(['zstd', '-dc', os.path.realpath(source)], stdout=subprocess.PIPE) as zstd:
            with tarfile.open(fileobj=zstd.stdout, mode='r|') as tar:
                for member in tar:
                    target = os.path.normpath(os.path.join(work_dir, member.name))
                    # Regular files only, and only inside work_dir. Yocto's archives also hold hard links
                    # that point outside the archive; their content is in it under another name.
                    if member.isfile() and target.startswith(work_dir + os.sep):
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with open(target, 'wb') as f:
                            shutil.copyfileobj(tar.extractfile(member), f)
        if zstd.returncode:
            raise OSError(f'zstd failed on {source}')
        yield work_dir
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def scan_recipe(command, source, scan_dir, name, version='', identify_purl=None, tag='', tmp_dir=None,
                scanner='scanoss-py'):  # fmt: skip
    """Scan one recipe's sources (a directory or a Yocto archive) with the scanner (`command`:
    scanoss-py, or scanoss-cli with scanner='scanoss-cli'), telling it the identified component when
    there is one. Returns (results path or None if the scan failed, reused).

    Results are kept in scan_dir at two levels:
    - per recipe: reused without even extracting the sources while they, the recipe version and
      the identified component stay the same (the key file);
    - per file (file_cache): otherwise every file is hashed and only the files whose MD5 has no
      result for this identified component yet are scanned (in a directory of their own, with the
      same relative paths). Cached and new results make the recipe's results file, the same as a
      scan of every file would. Files scanoss-py skips are recorded too, so they are not sent again.
    The results file has scanoss-py's shape whichever scanner ran (see cli_results).
    The API key reaches the scanner through the environment, never the command line."""
    base = os.path.join(scan_dir, re.sub(r'[^A-Za-z0-9.+-]', '_', f'{name}_{version}' if version else name) + tag)
    result, key_file = base + '.json', base + '.key.json'
    key = {'identify': identify_purl, 'sources': sources_digest(source)}
    if scanner != 'scanoss-py':
        key['scanner'] = scanner
    if os.path.isfile(result) and read_json(key_file) == key:
        return result, True
    os.makedirs(scan_dir, exist_ok=True)
    cache_path = file_cache_path(scan_dir, identify_purl, scanner)
    cache = read_file_cache(cache_path)
    try:
        with unpacked(source, tmp_dir) as src_dir:
            files = hash_files(src_dir)
            known = {rel for rel, md5 in files.items() if md5 in cache['scanned'] or f'{md5} {rel}' in cache['skipped']}
            todo = sorted(set(files) - known)
            if todo:
                found = scan_files(command, src_dir, todo, identify_purl, tmp_dir, all_files=not known, scanner=scanner)
                for rel in todo:  # the cache changes only once the scan has succeeded
                    if rel in found:
                        cache['scanned'][files[rel]] = found[rel]
                    else:
                        cache['skipped'].add(f'{files[rel]} {rel}')
    except FileNotFoundError as e:
        sys.exit(f'{e.filename} is not installed or not in PATH' + (f' (see --{scanner})' if e.filename != 'zstd' else ''))
    except subprocess.CalledProcessError as e:
        warn(f'{name}: {scanner} exited with code {e.returncode}')
        return None, False
    except (tarfile.TarError, OSError, ValueError) as e:
        warn(f'{name}: {e}')
        return None, False
    if todo:
        write_file_cache(cache_path, cache)
    merged = {rel: cache['scanned'][md5] for rel, md5 in sorted(files.items())
              if f'{md5} {rel}' not in cache['skipped'] and md5 in cache['scanned']}  # fmt: skip
    write_json(result + '.part', merged)
    os.replace(result + '.part', result)
    write_json(key_file, key)
    return result, False


def hash_files(directory):
    """{relative path ('/' separated): MD5} of every regular file under a directory."""
    files = {}
    for root, dirs, names in os.walk(directory):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(root, name)
            if os.path.isfile(path) and not os.path.islink(path):
                files[os.path.relpath(path, directory).replace(os.sep, '/')] = file_hashes(path)[0]
    return files


def scan_files(command, src_dir, todo, identify_purl, tmp_dir=None, all_files=False, scanner='scanoss-py'):
    """Scan some files of src_dir: the directory itself when it is all of them, else a copy of just
    those files, at the same relative paths, in a temporary directory. The identified component is
    given as scanoss-py settings (bom.include) or as a scanoss-cli --identify list.
    Returns {relative path: matches}, keyed like the paths in todo (both scanners name each file by
    its path relative to the directory scanned). Raises CalledProcessError when the scanner fails
    and ValueError when it writes no results file."""
    work_dir = os.path.abspath(tempfile.mkdtemp(prefix='scanoss-yocto-files-', dir=tmp_dir))
    try:
        scan_root = os.path.abspath(src_dir)
        if not all_files:
            scan_root = os.path.join(work_dir, 'files')
            for rel in todo:
                target = os.path.join(scan_root, *rel.split('/'))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copyfile(os.path.join(src_dir, *rel.split('/')), target)
        output, context, wfp = (os.path.join(work_dir, n) for n in ('results.json', 'context.json', 'files.wfp'))
        if scanner == 'scanoss-cli':
            cmd = [*command, 'scan', scan_root, '-o', output, '--include', 'licenses', '--save-wfp', wfp]
            if identify_purl:
                write_json(context, {'components': [{'purl': identify_purl}]})
                cmd += ['--identify', context]
        else:
            cmd = [*command, 'scan', '--quiet', scan_root, '-o', output]
            if identify_purl:
                write_json(context, {'bom': {'include': [{'purl': identify_purl}]}})
                cmd += ['--settings', context]
            else:
                cmd += ['--skip-settings-file']  # do not pick up a scanoss.json from the working directory
        if os.sep in cmd[0]:  # a path to the scanner: it runs from the work directory below
            cmd[0] = os.path.abspath(cmd[0])
        # scanoss-cli has no --quiet: its progress lines on stderr are not shown. The scanner runs in
        # the work directory, removed afterwards: files it leaves (bad_request-*.txt) go with it.
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, cwd=work_dir,
                       stderr=subprocess.DEVNULL if scanner == 'scanoss-cli' else None)  # fmt: skip
        results = read_json(output)
        if not isinstance(results, dict):
            raise ValueError(f'{scanner} wrote no results for {src_dir}')
        return cli_results(results, wfp_paths(wfp)) if scanner == 'scanoss-cli' else results
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def cli_results(results, scanned):
    """A scanoss-cli results file in scanoss-py's shape, so both are read alike: {path: [match]}
    for every file it fingerprinted (scanned), with the best match of each file (the lowest
    match_index: the batch scanner's first choice), or {'id': 'none'} when nothing matched.
    The component's licenses are those it declares."""
    best = {}
    for c in results.get('components') or []:
        if not isinstance(c, dict) or not c.get('purl'):
            continue
        licenses = [{'name': x['id'], 'source': 'component_declared'}
                    for x in c.get('licenses') or [] if isinstance(x, dict) and x.get('id')]  # fmt: skip
        for e in c.get('evidence') or []:
            rank = e.get('match_index', 0)
            if e.get('path') and (e['path'] not in best or rank < best[e['path']][0]):
                match = {'id': e.get('match_type') or 'file', 'purl': [c['purl']], 'version': c.get('version') or '',
                         'licenses': licenses}  # fmt: skip
                best[e['path']] = (rank, [match])
    return {path: best[path][1] if path in best else [{'id': 'none'}] for path in scanned}


def wfp_paths(wfp):
    """The paths of the files a WFP file fingerprints ('file=<md5>,<size>,<path>' lines)."""
    try:
        with open(wfp, encoding='utf-8', errors='replace') as f:
            return [line.rstrip('\n').split(',', 2)[2] for line in f if line.startswith('file=') and line.count(',') >= 2]
    except OSError:
        return []


def file_cache_path(scan_dir, identify_purl, scanner='scanoss-py'):
    """The per-file cache for one identified component (or for none) and one scanner: scan results
    depend on the file's content, on the component the scanner is told about and on the scanner."""
    context = re.sub(r'[^A-Za-z0-9.+-]', '_', identify_purl) if identify_purl else 'no-context'
    prefix = '' if scanner == 'scanoss-py' else scanner + '-'
    return os.path.join(scan_dir, 'file-cache', prefix + context + '.json.gz')


def read_file_cache(path):
    """{'scanned': {MD5: scanoss-py matches}, 'skipped': {'<MD5> <relative path>'}}; empty when
    the cache is missing or unreadable. Skipped files are recorded with their path, because
    scanoss-py skips by name and directory as well as by content."""
    try:
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            data = json.load(f)
        return {'scanned': dict(data['scanned']), 'skipped': set(data['skipped'])}
    except (OSError, ValueError, KeyError, TypeError):
        return {'scanned': {}, 'skipped': set()}


def write_file_cache(path, cache):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path + '.part', 'wt', encoding='utf-8') as f:
        json.dump({'scanned': cache['scanned'], 'skipped': sorted(cache['skipped'])}, f, separators=(',', ':'))
    os.replace(path + '.part', path)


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


def scan_recipes(recipes, idents, sources_dir, scan_dir, command, tmp_dir=None, scanner='scanoss-py'):
    """Scan every recipe that has sources under sources_dir, one at a time, showing progress.
    Returns ({recipe SPDXID: read_scan summary}, names whose scan failed, names with no sources there)."""
    os.makedirs(scan_dir, exist_ok=True)
    todo, no_dir = [], []
    for sid in sorted(recipes, key=lambda s: recipes[s]['spdx']['name']):
        spdx = recipes[sid]['spdx']
        d = recipe_sources(sources_dir, spdx['name'], spdx.get('versionInfo', ''))
        todo.append((sid, d)) if d else no_dir.append(spdx['name'])
    say(f'Scanning the sources of {len(todo)} recipes (results kept in {scan_dir}/) ...')
    scans, failed, reused, started = {}, [], 0, time.monotonic()
    for n, (sid, d) in enumerate(todo, 1):
        spdx = recipes[sid]['spdx']
        identity = (idents.get(sid) or {}).get('identity')
        label = f'  [{n:>{len(str(len(todo)))}}/{len(todo)}] {spdx["name"]} {spdx.get("versionInfo", "")}'.rstrip()
        t = time.monotonic()
        path, was_reused = scan_recipe(
            command, d, scan_dir, spdx['name'], spdx.get('versionInfo', ''), identity and identity['purl'],
            tmp_dir=tmp_dir, scanner=scanner,
        )
        if not path:
            failed.append(spdx['name'])
            say(f'{label:<44} scan failed, skipped')
            continue
        scans[sid] = read_scan(path)
        reused += was_reused
        say(f'{label:<44} {scans[sid]["files"]:>6} files  ' + ('reused' if was_reused else f'scanned in {elapsed(t)}'))
    say(f'  done in {elapsed(started)} ({len(scans) - reused} scanned, {reused} reused, {len(failed)} failed)')
    return scans, failed, no_dir


def scan_again_identified(spdx, identity, first_scan, args):
    """A recipe identified by its own scan was scanned without knowing what it is. Scan it again
    telling scanoss-py the component: fewer files end up under forks and mirrors.
    Returns the new scan summary, or the first one if this scan fails."""
    name, version = spdx['name'], spdx.get('versionInfo', '')
    path, reused = scan_recipe(scanner_command(args), recipe_sources(args.sources, name, version), args.scan_dir,
                               name, version, identity['purl'], tag='.identified', tmp_dir=args.tmp_dir,
                               scanner=args.scanner)  # fmt: skip
    if not path:
        return first_scan
    say(f'  {name}: identified by its scan; scan with that component as context ' + ('reused' if reused else 'done'))
    return read_scan(path)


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


def confirm_by_scan(info, rec, name, version):
    """A recipe that was not identified becomes identified (level 'scan') by the project that
    matches most of its files, vendored files aside (component_share). A project is a component
    and its copies, the same name under another owner or host (wayland-project/libinput and
    libinput/libinput); its files are counted together, and it is named by a resolve candidate
    among them that the download URL names (gitlab/xorg/lib/libx11 rather than mirror/libx11), else
    by the copy with most files (bluez/bluez rather than a mirror the file's hash also matched).
    It is taken:
    - when one of its copies is a resolve candidate and it matches at least half of the files, or
    - when the resolve API did not propose it, matches at least NOT_PROPOSED_MIN_FILES files and
      is named like the recipe (same_name): at least half of them when the name is the recipe's
      (json-c), NOT_PROPOSED_SHARE when the names only contain one another (mc-old for mc, a fork
      or a copy may be). The scan names the component, not reliably its version: the recipe's
      version is used.
    Returns the identity, or None."""
    if info.get('identity') or not rec['own_components']:
        return None
    projects = defaultdict(list)  # name -> [(component, files)]
    for c, k in top(rec['own_components'], None):
        projects[component_name(c)].append((c, k))
    copies = max(projects.values(), key=lambda cs: (sum(k for _, k in cs), -len(cs[0][0])))
    proposed = {split_purl(c['purl'])[0]: c for c in info.get('cands') or []}
    by_url = [c for c, _ in copies if c in proposed and (proposed[c].get('matched_by') in URL_MATCHES
                                                         or 'SOURCE_URL_MATCH' in notes_of(proposed[c]))]  # fmt: skip
    component = (by_url or [copies[0][0]])[0]
    n, m = component_share(rec, component)
    counted = rec['components'] if m == rec['files'] else rec['own_components']
    n += sum(counted.get(c, 0) for c, _ in copies if c != component)
    if not m or n / m < CONFIRM_SHARE:
        return None
    identity = proposed.get(component)
    if not identity:
        share = CONFIRM_SHARE if exact_name(component, name) else NOT_PROPOSED_SHARE
        if m < NOT_PROPOSED_MIN_FILES or n / m < share or not same_name(component, name):
            return None
        identity = {'purl': component, 'version': version, 'matched_by': 'scan'}
    info['identity'], info['level'], info['scan_share'] = identity, 'scan', (n, m)
    return identity


def plain_name(name):
    """A name in lower case, letters and digits only: json-c, json_c and JSON-C are one name."""
    return re.sub(r'[^a-z0-9]', '', name.lower())


def component_name(purl):
    """The plain name of a component: the last part of its PURL (pkg:github/json-c/json-c -> jsonc)."""
    return plain_name(split_purl(purl)[0].rsplit('/', 1)[-1])


def exact_name(purl, recipe_name):
    """True when a component's name is the recipe's (plain_name)."""
    return component_name(purl) == plain_name(recipe_name)


def same_name(purl, recipe_name):
    """True when a component's name and a recipe's name (plain_name) contain one another: tz and
    tzdata, util-linux and util-linux-libuuid. A collection that copies a project has a name of its own."""
    a, b = component_name(purl), plain_name(recipe_name)
    return bool(a and b) and (a in b or b in a)


def part_of(recipe_name, purl):
    """The project's name when a recipe builds one part of the component: its name is the
    component's plus a suffix that starts with a letter (util-linux-libuuid of util-linux), else
    None. The project's licenses are not the part's: libuuid is the BSD part of util-linux (GPL).
    A version suffix (glib-2.0, gtk+3) is the same project."""
    project = split_purl(purl)[0].rsplit('/', 1)[-1].lower()
    rest = recipe_name.lower()[len(project):]
    return project if recipe_name.lower().startswith(project) and re.match(r'-[a-z]', rest) else None


def check_identity_scan(pkg, info, rec, now):
    """Flag an identified recipe when its project matched less than half of the recipe's files
    (vendored files aside, see component_share) and another project matched more of them: the
    identification may be a mirror or simply wrong. A project is the identified component and its
    copies, the same name under another owner or host (gitlab/libinput/libinput and
    github/wayland-project/libinput). Recipes with fewer than NOT_PROPOSED_MIN_FILES files are not
    flagged. Returns True when flagged."""
    identity = (info or {}).get('identity')
    if not identity:
        return False
    own = split_purl(identity['purl'])[0]
    n, m = component_share(rec, own)
    counted = rec['components'] if m == rec['files'] else rec['own_components']
    copy = lambda c: c != own and component_name(c) == component_name(own)  # noqa: E731
    project = n + sum(k for c, k in counted.items() if copy(c))
    if not m or project / m >= CONFIRM_SHARE or m < NOT_PROPOSED_MIN_FILES:
        return False  # supported, or too few files to say
    if not any(k > project for c, k in counted.items() if c != own and not copy(c)):
        return False  # no other project has more of the recipe's files
    found = ', '.join(f'{c} ({k} files)' for c, k in top(counted)) or 'none'
    vendored = f' ({rec["files"] - m} files under vendored-dependency directories left out)' if m < rec['files'] else ''
    annotate(
        pkg,
        f'Check the identification: the source scan (told the recipe is {identity["purl"]}) matched it in only '
        f'{n} of {m} files{vendored}; top components: {found}',
        now,
    )
    return True


# ================================================================ 4. PURL and identification notes


def split_purl(purl):
    """'pkg:github/zeromq/libzmq@v4.3.5' -> ('pkg:github/zeromq/libzmq', 'v4.3.5')."""
    m = re.match(r'^(.*?)(?:@([^/@]*))?$', purl.split('?')[0])
    return m.group(1).lower(), (m.group(2) or '')


def purl_type(purl):
    return purl.split(':', 1)[-1].split('/', 1)[0].lower()


def candidate_purl(c):
    version = c.get('version') or ''
    return f'{c["purl"]}@{version}' if version and '@' not in c['purl'] else c['purl']


def public_location(location):
    """A download location as a PURL qualifier: ('download_url' | 'vcs_url', URL without ';params'
    and credentials). None for NOASSERTION, file:// and URLs that cannot be parsed."""
    parsed = parse_location(location or '')
    if not parsed or not parsed[0].scheme or parsed[0].scheme == 'file' or not parsed[0].hostname:
        return None
    u, _, is_git = parsed
    clean = urlunparse((u.scheme, u.hostname + (f':{u.port}' if u.port else ''), u.path, '', '', ''))
    if is_git:
        return 'vcs_url', clean if clean.startswith('git') else 'git+' + clean
    return 'download_url', clean


def git_commit(location):
    """The commit of a git download: Yocto's SPDX writes 'git+https://host/repo.git@<commit>'; an
    older (Honister) raw SRC_URI may carry ';rev=<commit>'. None when there is none."""
    parsed = parse_location(location or '')
    if not parsed or not parsed[2]:
        return None
    u, params, _ = parsed
    m = re.search(r'@([0-9a-fA-F]{7,40})$', u.path)
    commit = m.group(1) if m else params.get('rev', '')
    return commit.lower() if re.fullmatch(r'[0-9a-fA-F]{7,40}', commit) else None


def sbom_purl(entry, origin=None, level=None):
    """The PURL written to the SBOM for a recipe.
    - origin (the identified component, when the download URL confirms it): that component's PURL
      with the recipe's version (the component's own for '1.0+git…'; for level git-repo, the commit
      Yocto fetched). Also for types SCANOSS uses beyond the purl-spec registry (pkg:gitlab, pkg:gnu,
      pkg:sourceforge): the URL confirms the origin, and the type names where it is published.
    - otherwise pkg:generic/<recipe>@<version>?download_url=… (or vcs_url=…), from the recipe.
    None when there is neither an identification nor a download location."""
    version = entry['spdx'].get('versionInfo') or ''
    if origin:
        # cpan names are case-sensitive; every other type is written in lower case
        base = origin['purl'].split('@')[0] if purl_type(origin['purl']) == 'cpan' else split_purl(origin['purl'])[0]
        if level == 'git-repo':
            i = main_download(entry)
            version = (git_commit(entry['downloads'][i]['downloadLocation']) if i is not None else None) or version
        elif '+' in version and origin.get('version'):
            version = origin['version']
        return f'{base}@{quote(version, safe=".-_~")}' if version else base
    i = main_download(entry)
    location = public_location(entry['downloads'][i]['downloadLocation']) if i is not None else None
    if not location and not origin:
        return None
    purl = f'pkg:generic/{quote(entry["spdx"]["name"].lower(), safe=".-_~")}'
    if version:
        purl += f'@{quote(version, safe=".-_~")}'
    return purl + (f'?{location[0]}={quote(location[1], safe=":/@.-_~")}' if location else '')


def describe_match(c):
    how = {'md5': 'MD5', 'crc64': 'CRC64', 'url_rule': 'download URL', 'commit': 'commit in the URL',
           'name': 'name and version'}.get(c.get('matched_by'), c.get('matched_by'))  # fmt: skip
    flags = [f'matched by {how}', f'version {c.get("version_match") or "none"}']
    if c.get('name_match'):
        flags.append('name matches')
    return f'{candidate_purl(c)} ({", ".join(flags + sorted(notes_of(c)))})'


def resolution_note(info):
    """The annotation of a recipe's main source: what was looked up, the identification (or that
    there is none) and the other candidates SCANOSS returned."""
    identity, src = info['identity'], source_label(info['download'])
    if identity:
        note = f'Identified by SCANOSS as {candidate_purl(identity)}: {LEVELS[info["level"]]} (source {src}, {info["how"]})'
    else:
        note = f'Not identified by SCANOSS from {src} ({info["how"]}): no candidate is safe without the source scan'
    others = [c for c in info['cands'] if c is not identity]
    if others:
        total = (info['result'] or {}).get('total') or len(info['cands'])
        note += f'; {"other " if identity else ""}candidates ({total} in total): '
        note += ', '.join(describe_match(c) for c in others)
    if info['level'] == 'scan' and identity.get('matched_by') == 'scan':
        note += ('; not proposed by the resolve API: the source scan matched it in {} of {} files; the version is the '
                 "recipe's, as the scan names the component but not reliably its version").format(*info['scan_share'])
    elif info['level'] == 'scan':
        note += '; confirmed by the source scan: {} of {} files'.format(*info['scan_share'])
    return note


def apply_identity(entry, pkg, info, now):
    """Write a recipe's PURL into its SBOM package, and annotations that say how it was identified."""
    info = info or {}
    identity = info.get('identity')
    is_origin = info.get('level') in ORIGIN_LEVELS
    purl = sbom_purl(entry, identity if is_origin else None, info.get('level'))
    if purl:
        refs = [r for r in pkg.get('externalRefs', []) if r['referenceType'] != 'purl']
        pkg['externalRefs'] = [*refs, purl_ref(purl)]
    if info.get('download') is not None:
        annotate(pkg, resolution_note(info), now)
    if identity and purl and split_purl(purl)[0] != split_purl(identity['purl'])[0]:
        annotate(
            pkg,
            f'SCANOSS identifies this recipe as {candidate_purl(identity)}; the SBOM PURL is built from the '
            'Yocto recipe because the download URL does not confirm it as the origin',
            now,
        )
    elif not identity and purl:
        annotate(
            pkg,
            'Not identified by SCANOSS; the PURL is built from the Yocto recipe name, version and download location',
            now,
        )
    if info.get('others'):
        listed = ', '.join(f'{name}: {candidate_purl(c)}' for name, c in info['others'])
        annotate(pkg, f'Other sources of this recipe identified by SCANOSS: {listed}', now)


# ================================================================ 5. licenses


def license_candidates(cands, identity):
    """The components whose licenses may describe a recipe's source, identity first. When the
    identity was found by the file's hash, the other candidates found by that hash are the same
    file, so they follow (SCANOSS may have license data for one and not for another). Only those
    with the recipe's name (a collection that bundles the file has its own license) and with the
    recipe's version (has_version: another version may have another license). The identity is
    always asked; when it lacks the version, its answer is only recorded (see apply_licenses)."""
    if identity.get('matched_by') not in HASH_MATCHES:
        return [identity]
    own = split_purl(identity['purl'])[0].rsplit('/', 1)[-1].lower()

    def named_alike(c):  # the recipe's name, or the identity's with a distribution prefix (python-packaging)
        return c.get('name_match') or split_purl(c['purl'])[0].rsplit('/', 1)[-1].lower().endswith('-' + own)

    return [identity] + [c for c in cands if c is not identity and c.get('matched_by') in HASH_MATCHES and named_alike(c)
                         and has_version(c)]  # fmt: skip


def fetch_licenses(components, api_url, api_key):
    """Ask SCANOSS for the licenses of [(purl, version)]. Returns {(purl, version): answer}."""
    components, out = sorted(set(components)), {}
    for start in range(0, len(components), LICENSES_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in components[start : start + LICENSES_BATCH]]
        for item in api_post(api_url + LICENSES_PATH, {'components': batch}, api_key).get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out


def license_ids(item):
    """The license strings of one answer: the ids it lists, or its statement when that is an
    expression with OR / WITH. Empty when SCANOSS has no license data for the component."""
    statement = (item or {}).get('statement') or ''
    if re.search(r' (OR|WITH) ', statement) and valid_expression(statement):
        return [statement]
    return [lic['id'] for lic in (item or {}).get('licenses') or [] if isinstance(lic, dict) and lic.get('id')]


def other_version_reason(c, item):
    """Why SCANOSS's license answer for a candidate may not be the recipe's version's, or None
    when it is: the candidate lacks the version (has_version), or the answer is for another one."""
    asked, answered = c.get('version') or '', (item or {}).get('version') or ''
    # A component found by the scan alone is asked with the recipe's version; SCANOSS answers for
    # that version only if it knows it (checked below). A resolve candidate must have the version.
    found_by_scan = c.get('matched_by') == 'scan'
    of_version = f'they are the licenses of version {answered}' if answered else 'SCANOSS does not say of which version'
    if not asked or not (found_by_scan or has_version(c)):
        return f"SCANOSS does not know that component in the recipe's version; {of_version}"
    if answered != asked:
        return f'{of_version}, not of {asked}'
    return None


def apply_licenses(out, idents, api_url, api_key, extracted, now):
    """Set licenseConcluded of each identified recipe from the first of its license candidates
    SCANOSS has licenses for, in the recipe's version. Licenses of another version are only
    recorded in an annotation. Returns {recipe SPDXID: 'license API (first candidate)' or
    'license API (other candidate)'}."""
    lookups = {
        sid: license_candidates(info['cands'], info['identity']) for sid, info in idents.items() if info.get('identity')
    }
    if not lookups:
        return {}
    wanted = [(c['purl'], c.get('version') or '') for cands in lookups.values() for c in cands]
    answers, concluded = fetch_licenses(wanted, api_url, api_key), {}
    for sid, cands in sorted(lookups.items()):
        pkg = out[sid]
        for k, c in enumerate(cands):
            version = c.get('version') or ''
            item = answers.get((c['purl'], version))
            detected = sorted(set(license_ids(item)) - {'NONE', 'NOASSERTION'})
            terms = license_terms(detected, extracted)
            if not terms:
                continue
            project = part_of(pkg['name'], c['purl'])
            reason = (f'the recipe builds one part of {project}; the licenses are the whole project\'s'
                      if project else other_version_reason(c, item))  # fmt: skip
            if reason:
                annotate(pkg, f'Licenses SCANOSS has for {candidate_purl(c)}: {", ".join(detected)}; not used as '
                              f'licenseConcluded: {reason}', now)  # fmt: skip
                continue
            concluded_as = pkg['licenseConcluded'] = license_expression(terms, pkg['licenseDeclared'])
            note = f'Licenses detected by SCANOSS for {candidate_purl(c)}: {", ".join(detected)}'
            if concluded_as.strip('()') != ' AND '.join(detected):  # not written exactly as detected: say why
                if concluded_as == pkg['licenseDeclared']:
                    note += f'; all of them are in the declared license, which is kept: {concluded_as}'
                else:
                    note += f'; licenseConcluded: {concluded_as}'
            if k:
                note += (
                    f'; taken from candidate {candidate_purl(c)}, which matched the same source file '
                    f"({source_label(idents[sid]['download'])}) as the identified component {candidate_purl(cands[0])}, "
                    "which has no license data for the recipe's version"
                )
            annotate(pkg, note, now)
            concluded[sid] = f'license API ({"other" if k else "first"} candidate)'
            break
    return concluded


def fetch_evidence(components, api_url, api_key):
    """Ask SCANOSS which licenses it detected in each file of [(purl, version)].
    Returns {(purl, version): answer}. These are annotations only: if the service fails, a warning
    says so and the SBOM is written without them ({})."""
    components, out = sorted(set(components)), {}
    for start in range(0, len(components), EVIDENCE_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in components[start : start + EVIDENCE_BATCH]]
        answer = api_post(api_url + EVIDENCE_PATH, {'components': batch, 'search': EVIDENCE_SEARCH}, api_key, optional=True)
        if answer is None:
            warn('licenses detected in root license files are left out of the SBOM')
            return {}
        for item in answer.get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out


def root_license_files(item):
    """The license and notice files at the root of a release, from one /v3/license/evidence answer:
    [(file, 'license file' | 'notice file', {license: [detectors]})]. A file is at the root at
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
        detectors = defaultdict(set)
        for d in f.get('detections') or []:
            if isinstance(d, dict) and d.get('license_id'):
                detectors[d['license_id']].add(d.get('detector') or 'unknown')
        if detectors:
            found.append((f['file'], kind, {lic: sorted(ds) for lic, ds in sorted(detectors.items())}))
    return sorted(found)


def major_version(version):
    """The major number of a dotted version ('4.14.2' -> 4, 'v2.3' -> 2), or None for a label that
    is not one (a commit, a branch, a patch name)."""
    m = re.fullmatch(r'v?(\d+)\.\d+(?:[.+~-][\w.+~-]*)?', version or '')
    return int(m.group(1)) if m else None


def closest_version_usable(asked, answered):
    """True when the evidence of another version can stand for the recipe's: both are versions and
    share the major number. Across a major version a project may have changed its license."""
    major = major_version(asked)
    return major is not None and major == major_version(answered)


def apply_evidence(out, idents, api_url, api_key, now):
    """Annotate each identified recipe with the licenses SCANOSS detected in the license files at
    the root of its release: what the project itself says, as evidence. Never written to
    licenseDeclared or licenseConcluded. Asked for the identity in the recipe's version; when
    SCANOSS has only another version of the same major number, that version's files are used and
    the annotation names it. Returns {recipe SPDXID: (root_license_files, version or None)} for the
    recipes with any; the version is set when it is not the recipe's."""
    wanted = {sid: (info['identity']['purl'], info['identity']['version']) for sid, info in idents.items()
              if info.get('identity') and info['identity'].get('version')}  # fmt: skip
    answers = fetch_evidence(list(wanted.values()), api_url, api_key) if wanted else {}
    found = {}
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
            found[sid] = (files, other)
    return found


# Copyleft license families by strength. A license file is listed for review only when it adds a
# copyleft license at least as strong as the strongest one the recipe declares: that is what can
# change how the firmware may be shipped. Permissive variants (BSD-2 against BSD-3, X11 against MIT)
# and weaker licenses (LGPL in a GPL recipe) stay in the annotations.
COPYLEFT_STRONG = ('gpl-', 'agpl-', 'sspl-', 'osl-', 'eupl-')
COPYLEFT_WEAK = ('lgpl-', 'mpl-', 'epl-', 'cddl-', 'cpl-', 'ms-rl')


def copyleft(family):
    """2 for a strong copyleft family, 1 for a weak one, 0 for the others."""
    return 2 if family.startswith(COPYLEFT_STRONG) else 1 if family.startswith(COPYLEFT_WEAK) else 0


LICENSE_VERSION = re.compile(r'(?P<name>[A-Za-z]+(?:-[A-Za-z]+)*)-(?P<version>\d+(?:\.\d+)?)(?P<later>-or-later|\+)?(?:-only)?')


def license_version(lic):
    """(name, version, or_later) of a versioned license id ('GPL-2.0-or-later' -> ('gpl', (2, 0),
    True)), or None for one without a version (MIT, Apache-2.0 is ('apache', (2, 0), False)).
    A deprecated id with its exception in the name is read as its license (GPL-3.0-with-autoconf-
    exception as GPL-3.0)."""
    m = LICENSE_VERSION.fullmatch(re.sub(r'-with-[\w.-]+-exception$', '', lic.strip(), flags=re.IGNORECASE))
    if not m:
        return None
    return m['name'].lower(), tuple(int(x) for x in m['version'].split('.')), bool(m['later'])


def covered(lic, declared_ids):
    """True when a declared license already allows what a detected one asks: the same license in
    the same major version or a later one, or in an earlier one 'or later'. LGPL-3.0 covers GPL-3.0: it is
    written as additional permissions on GPL-3.0, so its releases ship the GPL-3.0 text too."""
    found = license_version(lic)
    if not found:
        return False
    name, version, _ = found
    for d in declared_ids:
        dv = license_version(d)
        if not dv:
            continue
        if dv[0] == name and (dv[1][0] >= version[0] or dv[2]):  # a new major version only is a new license
            return True
        if (name, version[0], dv[0], dv[1][0]) == ('gpl', 3, 'lgpl', 3):
            return True
    return False


def license_ids_of(expression):
    """The license ids in an expression: operators, parentheses and WITH exceptions left out."""
    tokens = tokenize(expression)
    return [t for i, t in enumerate(tokens) if t not in ('(', ')', *OPERATORS) and not (i and tokens[i - 1] == 'WITH')]


def uncovered_copyleft(declared, lic):
    """True when license id lic is a copyleft at least as strong as the strongest declared one and
    the declared license does not cover it (covered())."""
    floor = max([copyleft(f) for f in families(declared)] + [1])
    return any(copyleft(f) >= floor and not covered(lic, license_ids_of(declared)) for f in families(lic))


def detected_differs(declared, files):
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
        detectors = defaultdict(set)  # family -> detectors that found it in this file
        for lic, found_by in licenses.items():
            for f in families(lic):
                detectors[f].update(found_by)
        for lic in licenses:
            if any(uncovered_copyleft(declared, t) and all(len(detectors[f]) >= 2 for f in families(t))
                   for t in license_ids_of(lic)):  # fmt: skip
                outside.append(f'{lic} in {file}')
    return '; '.join(outside) or None


def judge_scan(rec, declared):
    """What the scan of a recipe says about its declared license. status is:
    'confirmed'      one component matches at least half of the files and every license it
                     declares belongs to the recipe's declared license;
    'not_confirmed'  otherwise;
    'no_declared'    the recipe declares no license (NONE, NOASSERTION), nothing to confirm.
    'outside' lists the licenses that component declares beyond the recipe's, with file counts."""
    component, n = dominant(rec)
    by_component = rec['declared'].get(component, Counter())
    declared_families = families(declared) - {'none', 'noassertion'}
    status, outside = 'no_declared', []
    if declared not in NO_LICENSE and declared_families:
        outside = [(lic, k) for lic, k in top(by_component, None) if families(lic) - declared_families]
        confirmed = rec['files'] and n / rec['files'] >= CONFIRM_SHARE and by_component and not outside
        status = 'confirmed' if confirmed else 'not_confirmed'
    return {'status': status, 'dominant': component, 'n': n, 'm': rec['files'],
            'declared_by_dominant': sorted(by_component), 'outside': outside, 'differs': bool(outside)}  # fmt: skip


def scan_note(rec, verdict, declared):
    """The annotation with what the scan found in a recipe when it does not confirm the declared
    license (evidence, not a conclusion). It speaks of licenses only: whether the recipe is
    identified is said in the identification annotation, not here."""
    components = ', '.join(f'{c} ({n} files)' for c, n in top(rec['components'])) or 'none'
    evidence = ', '.join(f'{lic} [{src}] ({n} files)' for (lic, src), n in top(rec['evidence'])) or 'none'
    head = f'Source scan: {verdict["m"]} files'
    if verdict['status'] == 'no_declared':
        return (
            f'{head}; the recipe declares no license ({declared}), so nothing is concluded. '
            f'Components found in its sources: {components}'
        )
    dominant_ = verdict['dominant']
    if not dominant_:
        licenses = 'No file matched a component'
    elif verdict['differs']:
        outside = ', '.join(f'{lic} ({k} files)' for lic, k in verdict['outside'][:5])
        licenses = (f'Licenses declared by the dominant component {dominant_} ({verdict["n"]} of {verdict["m"]} files): '
                    f"{outside} (not within the recipe's declared license)")  # fmt: skip
    elif verdict['declared_by_dominant']:
        licenses = (f'Licenses declared by the dominant component {dominant_} ({verdict["n"]} of {verdict["m"]} files): '
                    f"{', '.join(verdict['declared_by_dominant'])} (within the recipe's declared license, "
                    'but it matches too few files to confirm it)')  # fmt: skip
    else:
        licenses = f'The dominant component {dominant_} ({verdict["n"]} of {verdict["m"]} files) declares no license'
    return f'{head}. {licenses}. Top components: {components}. Top license evidence: {evidence}'


def apply_scan(pkg, rec, now):
    """Use the scan of a recipe on its license: when it confirms the declared license, and SCANOSS
    gave none, the declared license becomes licenseConcluded; otherwise only the evidence is
    recorded. A license the scan reports is never written. Returns the verdict."""
    verdict = judge_scan(rec, pkg['licenseDeclared'])
    verdict['concluded'] = False
    if verdict['status'] != 'confirmed':
        annotate(pkg, scan_note(rec, verdict, pkg['licenseDeclared']), now)
        return verdict
    note = f'Confirmed by source scan: {verdict["dominant"]}, {verdict["n"]} of {verdict["m"]} files'
    if pkg['licenseConcluded'] == 'NOASSERTION':
        pkg['licenseConcluded'] = pkg['licenseDeclared']
        verdict['concluded'] = True
    else:
        note += ' (licenseConcluded from the SCANOSS license API kept)'
    annotate(pkg, note, now)
    return verdict


def other_components(rec, own_names):
    """[(component, files)] found in a recipe's scan that are not the recipe itself, most files
    first. A component is the recipe itself when its name (the last part of its PURL) is one of
    own_names: the recipe's name and its identified component's, so mirrors and forks named the
    same do not count as other projects."""
    own = {n.lower() for n in own_names if n}
    return [(c, n) for c, n in top(rec['components'], None) if c.rsplit('/', 1)[-1] not in own]


def note_other_components(pkg, rec, identity, now, limit=25):
    """Annotate a recipe with the components the scan found in its sources besides itself.
    Returns how many, for an identified recipe (for one that is not, the list may include it)."""
    names = [pkg['name'], identity['purl'].rsplit('/', 1)[-1] if identity else '']
    others = other_components(rec, names)
    if not others:
        return 0
    listed = ', '.join(f'{c} ({n} files)' for c, n in others[:limit])
    listed += f', and {len(others) - limit} more' if len(others) > limit else ''
    share = f'{sum(n for _, n in others)} of {rec["files"]} files'
    if identity:
        head = f"Code from other components found in this recipe's sources ({share})"
    else:
        head = f"Components found in this recipe's sources ({share}; the recipe is not identified, so one may be itself)"
    annotate(
        pkg,
        f'{head}: {listed}. A match means the file is also in that component; check the files before '
        'treating it as included code',
        now,
    )
    return len(others) if identity else 0


def inherit_recipe_licenses(out, pkg_recipe, now):
    """An installed package takes its recipe's licenseConcluded, unless it declares a different
    license than the recipe (libavahi-core7 is LGPL; its recipe is GPL AND LGPL)."""
    for p, r in pkg_recipe.items():
        if p in out and r in out and out[r]['licenseConcluded'] != 'NOASSERTION':
            if out[p]['licenseDeclared'] == out[r]['licenseDeclared']:
                out[p]['licenseConcluded'] = out[r]['licenseConcluded']
                annotate(out[p], f'License concluded from recipe {out[r]["name"]}', now)


# ================================================================ 6. write the SBOM, print the summary


def write_sbom(path, image, out, relationships, now):
    packages, extracted = list(out.values()), image['extracted']
    for pkg in packages:  # last line of defence: no invalid license expression reaches the output
        for key in ('licenseDeclared', 'licenseConcluded'):
            if not valid_expression(pkg[key]):
                warn(f'{pkg["name"]}: invalid {key} {pkg[key]!r} replaced by a LicenseRef')
                pkg[key] = scanoss_ref(pkg[key], extracted)
    used = {
        ref
        for pkg in packages
        for key in ('licenseDeclared', 'licenseConcluded')
        for ref in re.findall(r'LicenseRef-[A-Za-z0-9.-]+', pkg[key])
    }
    for ref in sorted(used - extracted.keys()):
        define_ref(ref, ref[len('LicenseRef-') :], f'{ref} (license text not available)', extracted)
    doc = {
        'spdxVersion': 'SPDX-2.2',
        'dataLicense': 'CC0-1.0',
        'SPDXID': 'SPDXRef-DOCUMENT',
        'name': f'{image["name"]}-scanoss',
        'documentNamespace': f'https://scanoss.com/spdxdocs/{image["name"]}-{uuid.uuid4()}',
        'creationInfo': {'created': now, 'creators': ['Tool: scanoss-yocto', 'Organization: SCANOSS']},
        'packages': packages,
        'relationships': relationships,
    }
    if used:
        doc['hasExtractedLicensingInfos'] = [extracted[ref] for ref in sorted(used)]
    write_json(path, doc, indent=2)


def print_summary(args, image, out, recipes, shipped, build_only, idents, concluded_by, scans, verdicts,
                  with_other_code, flagged, failed, no_dir, kernels, detected):  # fmt: skip
    shipped = [sid for sid in shipped if sid in recipes]
    levels = Counter((idents.get(sid) or {}).get('level') for sid in shipped)
    concluded = Counter(concluded_by.get(sid, 'none') for sid in shipped)
    # A recipe with nothing to look up (no download, or only ssh / file URLs) is not in idents at all
    unconfirmed = [sid for sid in shipped if sid in idents and not idents[sid].get('identity')]
    with_matches = [sid for sid in unconfirmed if sid in scans and scans[sid]['components']]
    without_matches = [recipes[sid]['spdx']['name'] for sid in unconfirmed if sid not in with_matches]
    no_source = sorted(recipes[sid]['spdx']['name'] for sid in shipped if sid not in idents)
    level_text = {'file+url': 'file hash and download URL', 'url': 'download URL', 'git-repo': 'git repository URL',
                  'file': 'file hash and recipe name', 'scan': 'source scan'}  # fmt: skip

    def row(label, value, indent=4):
        say(f'{" " * indent}{label:<{40 - indent}}{value:>5}')

    def names(title, items):
        if items:
            say()
            say(f'{title} ({len(items)}):')
            line = ' '
            for name in sorted(items):
                if len(line) + len(name) > 98:
                    say(line.rstrip(','))
                    line = ' '
                line += f' {name},'
            say(line.rstrip(','))

    def details(title, lines):
        if lines:
            say()
            say(f'{title} ({len(lines)}):')
            for line in sorted(lines):
                say(f'  {line}')

    def doubt(sid):  # an identification the scan does not support: what was identified, what the scan points to
        rec, purl = scans[sid], split_purl(idents[sid]['identity']['purl'])[0]
        n, m = component_share(rec, purl)
        others = [(c, k) for c, k in top(rec['components'] if m == rec['files'] else rec['own_components'], None) if c != purl]
        line = f'{recipes[sid]["spdx"]["name"]}: identified as {purl} ({n} of {m} files)'
        return line + (f'; the scan points to {others[0][0]} ({others[0][1]} files)' if others else '')

    def spread(sid):  # matches over several components, none confirmed
        rec = scans[sid]
        component, n = dominant(rec)
        return (f'{recipes[sid]["spdx"]["name"]}: {len(rec["components"])} components; '
                f'most files in {component} ({n} of {rec["files"]})')  # fmt: skip

    say()
    say('Summary')
    say('  In the image')
    row('Installed packages', sum(1 for p in image['installed'] if p in out))
    row('Recipes they come from', len(shipped))
    row('Build-only recipes (not shipped)', len(build_only))
    say()
    say(f'  Identification of the {len(shipped)} recipes')
    row('Identified by SCANOSS', len(shipped) - len(unconfirmed) - len(no_source))
    for level, text in level_text.items():
        if levels[level]:
            row(text, levels[level], 6)
    row('No single component confirmed', len(unconfirmed))
    row('No source to look up', len(no_source))
    say()
    say(f'  licenseConcluded of the {len(shipped)} recipes')
    row('from SCANOSS license data', sum(n for k, n in concluded.items() if k.startswith('license API')))
    if args.sources:
        row('declared license, confirmed by scan', concluded['scan-confirmed'])
    row('not set (declared license only)', concluded['none'])
    say()
    say(f'  Root license files of the {len(shipped)} recipes (SCANOSS evidence; annotations only)')
    row('with licenses detected', sum(sid in detected for sid in shipped))
    row('  of them from the closest version', sum(bool(detected[sid][1]) for sid in shipped if sid in detected))
    if args.sources:
        say()
        say('  Source scan')
        row('Recipes scanned', len(scans))
        row('scan confirms the license', sum(v['status'] == 'confirmed' for v in verdicts.values()), 6)
        row('scan finds other licenses', sum(v['differs'] for v in verdicts.values()), 6)
        row('with code from other components', with_other_code, 6)
        row('No sources under --sources', len(no_dir))
        if kernels:
            row('Kernel, not scanned (--scan-kernel)', len(kernels))
    names('Scan failed, run again to retry', failed)
    names('Kernel not scanned; --scan-kernel scans it', kernels)
    details('Check these identifications (the scan does not support them)', [doubt(sid) for sid in flagged])
    differs = [out[sid] for sid in shipped if out[sid]['licenseDeclared'] not in NO_LICENSE
               and out[sid]['licenseConcluded'] not in ('NOASSERTION', out[sid]['licenseDeclared'])]  # fmt: skip
    # Every license SCANOSS gives is, by family, in the declared one: only the -only / -or-later
    # form differs (GPL-2.0 against GPL-2.0-or-later), or SCANOSS names part of the declared licenses.
    form_only = [p for p in differs if families(p['licenseConcluded']) <= families(p['licenseDeclared'])]
    copyleft_added = [p for p in differs if p not in form_only and any(
        uncovered_copyleft(p['licenseDeclared'], t) for t in license_ids_of(p['licenseConcluded']))]  # fmt: skip
    line = lambda p: f'{p["name"]}: declared {p["licenseDeclared"]}; SCANOSS {p["licenseConcluded"]}'  # noqa: E731
    details('SCANOSS license adds a copyleft the declared one does not cover', [line(p) for p in copyleft_added])
    details('SCANOSS license differs from the declared one (other licenses)',
            [line(p) for p in differs if p not in form_only and p not in copyleft_added])
    details('SCANOSS license differs only in form (-only / -or-later) or names part of the declared one',
            [line(p) for p in form_only])
    detected_differ = [(out[sid], detected_differs(out[sid]['licenseDeclared'], detected[sid][0]), detected[sid][1])
                       for sid in shipped if sid in detected]  # fmt: skip
    details('Detected copyleft license not in the declared one (root license files)',
            [f'{p["name"]}: declared {p["licenseDeclared"]}; detected {why}' + (f' (version {v})' if v else '')
             for p, why, v in detected_differ if why])  # fmt: skip
    details("No single component confirmed: matches were found, but none could be confirmed as the recipe's origin",
            [spread(sid) for sid in with_matches])  # fmt: skip
    names('No single component confirmed: not found by file hash or URL'
          + ('' if args.sources else '; scan the sources (--sources) to look further'), without_matches)  # fmt: skip
    names('No source to look up: own code, configuration, packagegroups, private URLs', no_source)
    say()
    say(f'SBOM written to {args.output}')


# ================================================================ SPDX license expressions


def load_license_ids():
    """The SPDX license and exception ids, from spdx-licenses.json next to the script."""
    path = os.path.join(HERE, 'spdx-licenses.json')
    if not os.path.exists(path):
        sys.exit(f'{path} is missing: keep spdx-licenses.json next to the script (it is the SPDX license list)')
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    return ({lic['licenseId'] for lic in data.get('licenses', [])},
            {e['licenseExceptionId'] for e in data.get('exceptions', [])})  # fmt: skip


LICENSE_IDS, EXCEPTION_IDS = load_license_ids()


def tokenize(expression):
    return re.findall(r'\(|\)|[^\s()]+', expression)


def is_license_id(token):
    """A license id valid in an SPDX 2.2 expression (not an exception, not an operator)."""
    if token.startswith('LicenseRef-'):
        return re.fullmatch(r'LicenseRef-[A-Za-z0-9.-]+', token) is not None
    return token in LICENSE_IDS or (token.endswith('+') and token[:-1] in LICENSE_IDS)


def valid_expression(expression):
    """True for a valid SPDX 2.2 license expression: known ids or LicenseRefs joined by AND / OR,
    balanced parentheses, exception ids only right after WITH. NONE and NOASSERTION only alone."""
    if expression in ('NONE', 'NOASSERTION'):
        return True
    tokens, pos = tokenize(expression), 0

    def term():
        nonlocal pos
        if pos >= len(tokens):
            return False
        if tokens[pos] == '(':
            pos += 1
            if not compound() or pos >= len(tokens) or tokens[pos] != ')':
                return False
            pos += 1
            return True
        if not is_license_id(tokens[pos]):
            return False
        pos += 1
        if pos < len(tokens) and tokens[pos] == 'WITH':
            if pos + 1 >= len(tokens) or tokens[pos + 1] not in EXCEPTION_IDS:
                return False
            pos += 2
        return True

    def compound():
        nonlocal pos
        if not term():
            return False
        while pos < len(tokens) and tokens[pos] in ('AND', 'OR'):
            pos += 1
            if not term():
                return False
        return True

    return bool(tokens) and compound() and pos == len(tokens)


def define_ref(ref, name, text, extracted):
    """Register a LicenseRef for hasExtractedLicensingInfos (an existing definition is kept)."""
    extracted.setdefault(ref, {'licenseId': ref, 'extractedText': text, 'name': name})
    return ref


def scanoss_ref(raw, extracted):
    ref = 'LicenseRef-scanoss-' + re.sub(r'[^A-Za-z0-9.-]', '-', raw)
    return define_ref(ref, raw, f'{raw} (as identified by SCANOSS)', extracted)


def declared_expression(raw, extracted):
    """A license as Yocto declares it -> valid SPDX 2.2. Deprecated ids take their current form;
    ids that are not SPDX ids, and exceptions used outside WITH, become LicenseRef-<id>. If the
    result is still not a valid expression, the whole string becomes one LicenseRef."""
    # Yocto package documents point at the recipe document for custom licenses; here all is one document
    raw = re.sub(r'DocumentRef-[A-Za-z0-9.-]+:', '', (raw or '').strip())
    for old, new in DEPRECATED_LICENSES.items():
        raw = re.sub(rf'(?<![\w.+-]){re.escape(old)}(?![\w.+-])', f'({new})', raw)
    if raw == 'CLOSED':
        return 'NONE'
    if raw in ('', 'NONE', 'NOASSERTION'):
        return raw or 'NOASSERTION'
    out = []
    for tok in tokenize(raw):
        after_with = bool(out) and out[-1] == 'WITH'
        if tok in ('(', ')', *OPERATORS) or is_license_id(tok) or (after_with and tok in EXCEPTION_IDS):
            out.append(tok)
            continue
        ref = 'LicenseRef-' + re.sub(r'[^A-Za-z0-9.-]', '-', re.sub(r'^LicenseRef-', '', tok))
        define_ref(ref, tok, f'{tok}: license named in the Yocto recipe metadata, not an SPDX license id', extracted)
        if after_with:  # X WITH <not an exception> -> X AND LicenseRef-<it>
            out[-1] = 'AND'
        out.append(ref)
    expression = ' '.join(out).replace('( ', '(').replace(' )', ')')
    if valid_expression(expression):
        return expression
    ref = 'LicenseRef-' + re.sub(r'[^A-Za-z0-9.-]+', '-', raw).strip('-')
    return define_ref(ref, raw, f'{raw}: license expression from the Yocto recipe metadata', extracted)


def normalize_id(raw, extracted):
    """One license string from SCANOSS -> a valid SPDX term, written as SCANOSS returns it
    (GPL-2.0 stays GPL-2.0). Anything that is not a valid id or expression becomes a LicenseRef."""
    raw = raw.strip()
    if raw in DEPRECATED_LICENSES:
        return f'({DEPRECATED_LICENSES[raw]})'
    if raw in LICENSE_IDS:
        return raw
    if is_license_id(raw):  # a well-formed LicenseRef: keep it, and make sure it is defined
        return define_ref(raw, raw[len('LicenseRef-') :], f'{raw} (as identified by SCANOSS)', extracted)
    if len(tokenize(raw)) > 1 and valid_expression(raw):  # a whole expression returned as one id
        return f'({raw})'
    return scanoss_ref(raw, extracted)


def license_terms(ids, extracted):
    """License strings from SCANOSS -> sorted valid SPDX terms (see normalize_id)."""
    return sorted({normalize_id(i, extracted) for i in ids if i and i not in ('NOASSERTION', 'NONE')})


def license_expression(terms, declared):
    """Terms -> one SPDX expression. When every term already appears in the declared expression,
    that expression is kept (so 'Apache-2.0 OR BSD-3-Clause' stays a choice, not an AND)."""
    if not terms:
        return 'NOASSERTION'
    declared_terms = set(re.findall(r'[A-Za-z0-9.+-]+', declared)) - set(OPERATORS)
    if declared != 'NOASSERTION' and all(t.strip('()') in declared_terms for t in terms):
        return declared
    return ' AND '.join(terms)


def families(expression):
    """The license families in an expression: GPL-2.0, GPL-2.0-only, GPL-2.0-or-later and GPL-2.0+
    are all 'gpl-2.0'. Operators and WITH exceptions are left out."""
    out, tokens = set(), tokenize(expression)
    for i, tok in enumerate(tokens):
        if tok not in ('(', ')', *OPERATORS) and not (i and tokens[i - 1] == 'WITH'):
            out.add(re.sub(r'(-only|-or-later|\+)$', '', tok.strip().lower()))
    return out


# ================================================================ small helpers


def run(cmd, **kwargs):
    """Run an external tool; stop with a readable message if it is missing or fails."""
    try:
        return subprocess.run(cmd, check=True, **kwargs)
    except FileNotFoundError:
        sys.exit(f'{cmd[0]} is not installed or not in PATH')
    except subprocess.CalledProcessError as e:
        sys.exit(f'{cmd[0]} failed with exit code {e.returncode}')


def read_json(path):
    """The JSON content of a file, or None if it is missing or not JSON."""
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def write_json(path, data, **kwargs):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, **kwargs)


def warn(text):
    print(f'warning: {text}', file=sys.stderr)


def say(text=''):
    """A progress or summary line (stderr, flushed so it shows while a step runs)."""
    print(text, file=sys.stderr, flush=True)


def elapsed(start):
    s = time.monotonic() - start
    return f'{s:.1f} s' if s < 60 else f'{int(s // 60)} min {int(s % 60):02d} s'


def purl_ref(purl):
    return {'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl', 'referenceLocator': purl}


def annotate(pkg, text, when):
    pkg.setdefault('annotations', []).append(
        {'annotator': 'Tool: SCANOSS', 'annotationType': 'OTHER', 'annotationDate': when, 'comment': text}
    )


if __name__ == '__main__':
    main()
