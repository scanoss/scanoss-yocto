"""Yocto download locations (SRC_URI entries): parsing them and what may be shown or sent of them."""

from __future__ import annotations

import os
import re
from typing import NamedTuple
from urllib.parse import ParseResult, urlparse, urlunparse

from .model import SpdxPackage, YoctoPackage


class Location(NamedTuple):
    """A parsed Yocto download location."""

    url: ParseResult
    params: dict[str, str]
    is_git: bool


def parse_location(location: str) -> Location | None:
    """A Yocto download location ('git+https://host/repo;branch=main', 'crate://crates.io/a/1.0')
    -> its URL, its parameters and whether it is git, or None when it cannot be parsed."""
    prefixed = location.startswith(('git+', 'gitsm+'))
    url, *params = (location.split('+', 1)[1] if prefixed else location).split(';')
    try:
        u = urlparse(url)
        u.port  # noqa: B018 (raises ValueError on a malformed port)
    except ValueError:
        return None
    pairs = (p.split('=', 1) for p in params if '=' in p)
    return Location(u, {k: v for k, v in pairs}, prefixed or u.scheme in ('git', 'gitsm'))


def has_credentials(u: ParseResult) -> bool:
    return bool(u.username or u.password or '@' in u.netloc)


def location_has_credentials(location: str) -> bool:
    parsed = parse_location(location)
    return parsed is None or has_credentials(parsed.url)


def clean_location(location: str | None) -> str:
    """A download location as written to the SBOM: as Yocto gives it, without the ';param=value'
    suffixes of a raw SRC_URI entry; NOASSERTION when it is missing or carries credentials."""
    if not location or location_has_credentials(location):
        return 'NOASSERTION'
    return location.split(';')[0]


def main_download(entry: YoctoPackage) -> int | None:
    """Index of the download that identifies the recipe: the first one that is not a crate
    (Rust recipes list every crate they vendor after their own source)."""
    for i, d in enumerate(entry.downloads):
        loc = d.get('downloadLocation') or ''
        if loc and loc != 'NOASSERTION' and not loc.startswith('crate://'):
            return i
    return None


def source_filename(location: str) -> str | None:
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


def source_label(download: SpdxPackage) -> str:
    return source_filename(download.get('downloadLocation') or '') or download.get('name', 'source')


def public_location(location: str | None) -> tuple[str, str] | None:
    """A download location as a PURL qualifier: ('download_url' | 'vcs_url', URL without ';params'
    and credentials). None for NOASSERTION, file:// and URLs that cannot be parsed."""
    parsed = parse_location(location or '')
    if not parsed or not parsed.url.scheme or parsed.url.scheme == 'file' or not parsed.url.hostname:
        return None
    u = parsed.url
    clean = urlunparse((u.scheme, parsed.url.hostname + (f':{u.port}' if u.port else ''), u.path, '', '', ''))
    if parsed.is_git:
        return 'vcs_url', clean if clean.startswith('git') else 'git+' + clean
    return 'download_url', clean


def git_commit(location: str | None) -> str | None:
    """The commit of a git download: Yocto's SPDX writes 'git+https://host/repo.git@<commit>'; an
    older (Honister) raw SRC_URI may carry ';rev=<commit>'. None when there is none."""
    parsed = parse_location(location or '')
    if not parsed or not parsed.is_git:
        return None
    m = re.search(r'@([0-9a-fA-F]{7,40})$', parsed.url.path)
    commit = m.group(1) if m else parsed.params.get('rev', '')
    return commit.lower() if re.fullmatch(r'[0-9a-fA-F]{7,40}', commit) else None


def resolve_url_for(location: str) -> str | None:
    """The download URL as sent to SCANOSS, or None: http(s), git and crate URLs, never with
    credentials or a port, without ';params', query or fragment."""
    parsed = parse_location(location)
    if not parsed:
        return None
    u = parsed.url
    if u.scheme not in ('http', 'https', 'crate', 'git') or has_credentials(u) or u.port is not None:
        return None
    clean = urlunparse((u.scheme, u.hostname or '', u.path, '', '', ''))
    return 'git+' + clean if location.startswith(('git+', 'gitsm+')) else clean
