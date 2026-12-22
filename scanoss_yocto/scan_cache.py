"""Scan results kept per file, so a later run scans only what changed."""

import gzip
import json
import os
import re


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
