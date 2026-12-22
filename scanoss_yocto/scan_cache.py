"""Scan results kept per file, so a later run scans only what changed."""

from __future__ import annotations

import gzip
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FileCache:
    """Scan results by file. Skipped files are recorded with their path, because scanoss-py skips by
    name and directory as well as by content."""

    scanned: dict[str, list[Any]] = field(default_factory=dict)  # MD5 -> scanoss-py matches
    skipped: set[str] = field(default_factory=set)  # '<MD5> <relative path>'


def file_cache_path(scan_dir: str, identify_purl: str | None, scanner: str = 'scanoss-py') -> str:
    """The per-file cache for one identified component (or for none) and one scanner: scan results
    depend on the file's content, on the component the scanner is told about and on the scanner."""
    context = re.sub(r'[^A-Za-z0-9.+-]', '_', identify_purl) if identify_purl else 'no-context'
    prefix = '' if scanner == 'scanoss-py' else scanner + '-'
    return os.path.join(scan_dir, 'file-cache', prefix + context + '.json.gz')


def read_file_cache(path: str) -> FileCache:
    """The cache in a file; empty when it is missing or unreadable."""
    try:
        with gzip.open(path, 'rt', encoding='utf-8') as f:
            data = json.load(f)
        return FileCache(dict(data['scanned']), set(data['skipped']))
    except (OSError, ValueError, KeyError, TypeError):
        return FileCache()


def write_file_cache(path: str, cache: FileCache) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path + '.part', 'wt', encoding='utf-8') as f:
        json.dump({'scanned': cache.scanned, 'skipped': sorted(cache.skipped)}, f, separators=(',', ':'))
    os.replace(path + '.part', path)
