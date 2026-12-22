"""What is asked to SCANOSS about each source download: its hash, its URL, its name and version."""

import os

from .locations import parse_location, resolve_url_for, source_filename
from .util import file_hashes, warn


def spdx_checksum(download, algorithm):
    for c in download.get('checksums') or []:
        if c.get('algorithm') == algorithm and c.get('checksumValue'):
            return c['checksumValue'].lower()
    return None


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
