"""What is asked to SCANOSS about each source download: its hash, its URL, its name and version."""

from __future__ import annotations

import os
from typing import Mapping, NamedTuple

from .locations import parse_location, resolve_url_for, source_filename
from .model import SpdxPackage, YoctoPackage
from .util import file_hashes, warn


class SourceRef(NamedTuple):
    """The download a source sent to SCANOSS comes from."""

    recipe: str  # SPDXID
    position: int  # in the recipe's downloads
    how: str  # what is looked up: where the MD5 comes from, or the URL


def spdx_checksum(download: SpdxPackage, algorithm: str) -> str | None:
    for c in download.get('checksums') or []:
        if c.get('algorithm') == algorithm and c.get('checksumValue'):
            return c['checksumValue'].lower()
    return None


def source_md5(download: SpdxPackage, downloads_dir: str | None = None) -> tuple[str | None, str]:
    """(MD5 or None, where it comes from) of one source: the file in the downloads directory,
    else the MD5 the Yocto SPDX records. A file whose SHA256 differs from the SPDX is ignored."""
    name = source_filename(download.get('downloadLocation') or '')
    path = os.path.join(downloads_dir, name) if downloads_dir and name else None
    if path and os.path.isfile(path):
        md5, sha256 = file_hashes(path)
        if spdx_checksum(download, 'SHA256') in (None, sha256):
            return md5, f'MD5 of {name}'
        warn(f'{name}: SHA256 differs from the Yocto SPDX; file ignored')
    recorded = spdx_checksum(download, 'MD5')
    return (recorded, 'MD5 recorded in the Yocto SPDX') if recorded else (None, 'no file and no MD5')


def source_hint(download: SpdxPackage, recipe: SpdxPackage) -> tuple[str, str]:
    """(name, version) sent with a source: the crate's own for crate:// sources, else the recipe's."""
    parsed = parse_location(download.get('downloadLocation') or '')
    parts = [p for p in parsed.url.path.split('/') if p] if parsed else []
    if parsed and parsed.url.scheme == 'crate' and len(parts) >= 2:
        return parts[-2], parts[-1]
    return recipe.get('name', ''), recipe.get('versionInfo', '')


def resolve_requests(
    recipes: Mapping[str, YoctoPackage], downloads_dir: str | None = None, send_urls: bool = True
) -> tuple[list[dict[str, str]], dict[str, SourceRef]]:
    """What is sent to the resolve service: one source per download, with its MD5 and/or its URL
    (unless --hashes-only), name and version. Downloads with neither are not sent.
    Returns (sources, {source id: the download it comes from})."""
    sources: list[dict[str, str]] = []
    refs: dict[str, SourceRef] = {}
    for sid in sorted(recipes):
        for i, d in enumerate(recipes[sid].downloads):
            md5, how = source_md5(d, downloads_dir)
            url = resolve_url_for(d.get('downloadLocation') or '') if send_urls else None
            if not md5 and not url:
                continue
            name, version = source_hint(d, recipes[sid].spdx)
            id_ = f's{len(sources) + 1}'
            source = {'id': id_, 'md5': md5, 'url': url, 'name': name, 'version': version}
            sources.append({k: v for k, v in source.items() if v})
            refs[id_] = SourceRef(sid, i, how if md5 else 'download URL')
    return sources, refs
