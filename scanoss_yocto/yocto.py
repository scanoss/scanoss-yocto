"""Reading the SPDX archive of a Yocto build: what is installed, and the recipes it comes from."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tarfile
from typing import Iterable, Iterator

from .errors import ScanossYoctoError
from .model import Image, Json, YoctoPackage
from .util import run_tool

# Packages only the recipe that builds the Linux kernel produces (linux-yocto, linux-raspberrypi, linux-imx...):
# kernel-<version>, kernel-image*, kernel-base, kernel-modules, kernel-vmlinux*. Not kernel-module-<name>:
# out-of-tree modules built by recipes of their own produce those too.
KERNEL_PACKAGE = re.compile(r'kernel-(\d|image|base$|modules$|vmlinux)')


def load_documents(path: str) -> Iterator[Json]:
    """Yield every *.spdx.json document from the archive (or from an extracted directory)."""
    if os.path.isdir(path):
        for name in sorted(os.listdir(path)):
            if name.endswith('.spdx.json'):
                with open(os.path.join(path, name), 'rb') as f:
                    yield json.load(f)
        return
    if not os.path.isfile(path):
        raise ScanossYoctoError(f'{path} not found')
    if path.endswith('.zst'):
        # realpath: Yocto's <image>.rootfs.spdx.tar.zst is a symlink to the dated file, and zstd skips symlinks
        archive = os.path.realpath(path)
        tar = tarfile.open(fileobj=io.BytesIO(run_tool(['zstd', '-dc', archive], stdout=subprocess.PIPE).stdout))
    else:
        tar = tarfile.open(path)
    with tar:
        for member in tar:
            if member.isfile() and member.name.endswith('.spdx.json'):
                document = tar.extractfile(member)
                if document:
                    yield json.load(document)


def local_id(ref: str) -> str:
    """'DocumentRef-recipe-avahi:SPDXRef-Recipe-avahi' -> 'SPDXRef-Recipe-avahi'.
    Yocto writes ids like SPDXRef-Package-libstdc++6; SPDX 2.2 allows only [A-Za-z0-9.-]."""
    return re.sub(r'[^A-Za-z0-9.-]', '-', ref.split(':', 1)[-1])


def read_yocto(docs: Iterable[Json]) -> Image:
    """Index the Yocto SPDX documents."""
    image = Image()
    packages, deps = image.packages, image.deps
    for doc in docs:
        for lic in doc.get('hasExtractedLicensingInfos', []):
            image.extracted.setdefault(lic['licenseId'], lic)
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
            packages[recipe['SPDXID']] = YoctoPackage(recipe, 'recipe', downloads)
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
            image.name, image.id = doc['name'], img['SPDXID']
            packages[img['SPDXID']] = YoctoPackage(img, 'image')
            image.installed = [local_id(r['relatedSpdxElement']) for r in rels if r['relationshipType'] == 'CONTAINS']
        else:  # the document of one binary package
            for p in doc.get('packages', []):
                if p['SPDXID'].startswith('SPDXRef-Package-'):
                    raw_id, p['SPDXID'] = p['SPDXID'], local_id(p['SPDXID'])
                    packages[p['SPDXID']] = YoctoPackage(p, 'package')
                    for r in rels:
                        if r['relationshipType'] == 'GENERATED_FROM' and r['spdxElementId'] == raw_id:
                            image.pkg_recipe[p['SPDXID']] = local_id(r['relatedSpdxElement'])
    if not image.id:
        raise ScanossYoctoError('no image document found in the SPDX archive')
    return image


def kernel_recipes(image: Image) -> set[str]:
    """SPDXIDs of the recipes that build the Linux kernel: those that produce a package named like
    KERNEL_PACKAGE (kernel-6.6.23-imx-…, kernel-image-…, kernel-modules). A recipe that only
    produces kernel-module-<name> packages (an out-of-tree module) is not one."""
    return {
        recipe
        for pkg, recipe in image.pkg_recipe.items()
        if pkg in image.packages and KERNEL_PACKAGE.match(image.packages[pkg].spdx['name'])
    }


def is_host_tool(name: str) -> bool:
    """Recipes that build tools for the build machine: never part of the image."""
    return name.endswith(('-native', '-cross', '-crosssdk')) or name.startswith(
        ('nativesdk-', 'gcc-cross', 'binutils-cross')
    )


def classify_recipes(image: Image) -> tuple[set[str], set[str]]:
    """(shipped, build_only) recipe SPDXIDs. Shipped: at least one of its packages is installed.
    Build-only: a target recipe something shipped needs to build, directly or not, that installs
    nothing. Host tools are in neither."""
    packages = image.packages
    shipped = {image.pkg_recipe[p] for p in image.installed if p in image.pkg_recipe}
    build_only: set[str] = set()
    frontier = set(shipped)
    while frontier:
        new = {
            a
            for a, kind, b in image.deps
            if kind == 'BUILD_DEPENDENCY_OF' and b in frontier and a not in shipped
            and a in packages and packages[a].kind == 'recipe' and not is_host_tool(packages[a].spdx['name'])
        }  # fmt: skip
        frontier = new - build_only
        build_only |= new
    return shipped, build_only
