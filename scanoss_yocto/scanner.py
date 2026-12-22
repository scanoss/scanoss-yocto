"""Scanning recipes' sources with scanoss-py or scanoss-cli."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from dataclasses import dataclass
from typing import Iterable, Iterator, Mapping

from .errors import ScanossYoctoError
from .model import Identification, Json, Scan, YoctoPackage
from .scan_cache import file_cache_path, read_file_cache, write_file_cache
from .scan_results import read_scan
from .util import elapsed, file_hashes, read_json, say, warn, write_json


@dataclass(frozen=True)
class Scanner:
    """How to scan, and where results are kept."""

    command: list[str]  # how to run it, e.g. ['uvx', '--from', 'scanoss', 'scanoss-py']
    scan_dir: str  # results are kept and reused here
    tmp_dir: str | None = None  # where sources are extracted; None: the system's temporary directory
    name: str = 'scanoss-py'  # or 'scanoss-cli'

    @property
    def is_cli(self) -> bool:
        return self.name == 'scanoss-cli'


def recipe_sources(sources_dir: str, name: str, version: str) -> str | None:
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


def sources_digest(source: str) -> str:
    """A fingerprint of a recipe's sources, to notice when they change: the archive's SHA256, or
    the path and MD5 of every file of a directory."""
    if os.path.isfile(source):
        return 'archive ' + file_hashes(source)[1]
    listing = ''.join(f'{path}\t{md5}\n' for path, md5 in hash_files(source).items())
    return hashlib.sha256(listing.encode('utf-8', 'surrogateescape')).hexdigest()


@contextlib.contextmanager
def unpacked(source: str, tmp_dir: str | None = None) -> Iterator[str]:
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
                    content = tar.extractfile(member) if member.isfile() else None
                    if content and target.startswith(work_dir + os.sep):
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        with open(target, 'wb') as f:
                            shutil.copyfileobj(content, f)
        if zstd.returncode:
            raise OSError(f'zstd failed on {source}')
        yield work_dir
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def hash_files(directory: str) -> dict[str, str]:
    """{relative path ('/' separated): MD5} of every regular file under a directory."""
    files = {}
    for root, dirs, names in os.walk(directory):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(root, name)
            if os.path.isfile(path) and not os.path.islink(path):
                files[os.path.relpath(path, directory).replace(os.sep, '/')] = file_hashes(path)[0]
    return files


def scan_files(
    scanner: Scanner, src_dir: str, todo: list[str], identify_purl: str | None, all_files: bool = False
) -> Json:
    """Scan some files of src_dir: the directory itself when it is all of them, else a copy of just
    those files, at the same relative paths, in a temporary directory. The identified component is
    given as scanoss-py settings (bom.include) or as a scanoss-cli --identify list.
    Returns {relative path: matches}, keyed like the paths in todo (both scanners name each file by
    its path relative to the directory scanned). Raises CalledProcessError when the scanner fails
    and ValueError when it writes no results file."""
    work_dir = os.path.abspath(tempfile.mkdtemp(prefix='scanoss-yocto-files-', dir=scanner.tmp_dir))
    try:
        scan_root = os.path.abspath(src_dir)
        if not all_files:
            scan_root = os.path.join(work_dir, 'files')
            for rel in todo:
                target = os.path.join(scan_root, *rel.split('/'))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copyfile(os.path.join(src_dir, *rel.split('/')), target)
        output, context, wfp = (os.path.join(work_dir, n) for n in ('results.json', 'context.json', 'files.wfp'))
        if scanner.is_cli:
            cmd = [*scanner.command, 'scan', scan_root, '-o', output, '--include', 'licenses', '--save-wfp', wfp]
            if identify_purl:
                write_json(context, {'components': [{'purl': identify_purl}]})
                cmd += ['--identify', context]
        else:
            cmd = [*scanner.command, 'scan', '--quiet', scan_root, '-o', output]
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
                       stderr=subprocess.DEVNULL if scanner.is_cli else None)  # fmt: skip
        results = read_json(output)
        if not isinstance(results, dict):
            raise ValueError(f'{scanner.name} wrote no results for {src_dir}')
        return cli_results(results, wfp_paths(wfp)) if scanner.is_cli else results
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def cli_results(results: Json, scanned: Iterable[str]) -> Json:
    """A scanoss-cli results file in scanoss-py's shape, so both are read alike: {path: [match]}
    for every file it fingerprinted (scanned), with the best match of each file (the lowest
    match_index: the batch scanner's first choice), or {'id': 'none'} when nothing matched.
    The component's licenses are those it declares."""
    best: dict[str, tuple[int, list[Json]]] = {}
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


def wfp_paths(wfp: str) -> list[str]:
    """The paths of the files a WFP file fingerprints ('file=<md5>,<size>,<path>' lines)."""
    try:
        with open(wfp, encoding='utf-8', errors='replace') as f:
            return [line.rstrip('\n').split(',', 2)[2] for line in f if line.startswith('file=') and line.count(',') >= 2]
    except OSError:
        return []


def scan_recipe(
    scanner: Scanner, source: str, name: str, version: str = '', identify_purl: str | None = None, tag: str = ''
) -> tuple[str | None, bool]:
    """Scan one recipe's sources (a directory or a Yocto archive), telling the scanner the identified
    component when there is one. Returns (results path or None if the scan failed, reused).

    Results are kept in scan_dir at two levels:
    - per recipe: reused without even extracting the sources while they, the recipe version and
      the identified component stay the same (the key file);
    - per file (file_cache): otherwise every file is hashed and only the files whose MD5 has no
      result for this identified component yet are scanned (in a directory of their own, with the
      same relative paths). Cached and new results make the recipe's results file, the same as a
      scan of every file would. Files scanoss-py skips are recorded too, so they are not sent again.
    The results file has scanoss-py's shape whichever scanner ran (see cli_results).
    The API key reaches the scanner through the environment, never the command line."""
    base = os.path.join(scanner.scan_dir, re.sub(r'[^A-Za-z0-9.+-]', '_', f'{name}_{version}' if version else name) + tag)
    result, key_file = base + '.json', base + '.key.json'
    key = {'identify': identify_purl, 'sources': sources_digest(source)}
    if scanner.name != 'scanoss-py':
        key['scanner'] = scanner.name
    if os.path.isfile(result) and read_json(key_file) == key:
        return result, True
    os.makedirs(scanner.scan_dir, exist_ok=True)
    cache_path = file_cache_path(scanner.scan_dir, identify_purl, scanner.name)
    cache = read_file_cache(cache_path)
    try:
        with unpacked(source, scanner.tmp_dir) as src_dir:
            files = hash_files(src_dir)
            known = {rel for rel, md5 in files.items() if md5 in cache.scanned or f'{md5} {rel}' in cache.skipped}
            todo = sorted(set(files) - known)
            if todo:
                found = scan_files(scanner, src_dir, todo, identify_purl, all_files=not known)
                for rel in todo:  # the cache changes only once the scan has succeeded
                    if rel in found:
                        cache.scanned[files[rel]] = found[rel]
                    else:
                        cache.skipped.add(f'{files[rel]} {rel}')
    except FileNotFoundError as e:
        option = f' (see --{scanner.name})' if e.filename != 'zstd' else ''
        raise ScanossYoctoError(f'{e.filename} is not installed or not in PATH{option}') from e
    except subprocess.CalledProcessError as e:
        warn(f'{name}: {scanner.name} exited with code {e.returncode}')
        return None, False
    except (tarfile.TarError, OSError, ValueError) as e:
        warn(f'{name}: {e}')
        return None, False
    if todo:
        write_file_cache(cache_path, cache)
    merged = {rel: cache.scanned[md5] for rel, md5 in sorted(files.items())
              if f'{md5} {rel}' not in cache.skipped and md5 in cache.scanned}  # fmt: skip
    write_json(result + '.part', merged)
    os.replace(result + '.part', result)
    write_json(key_file, key)
    return result, False


def scan_recipes(
    scanner: Scanner, recipes: Mapping[str, YoctoPackage], idents: Mapping[str, Identification], sources_dir: str
) -> tuple[dict[str, Scan], list[str], list[str]]:
    """Scan every recipe that has sources under sources_dir, one at a time, showing progress.
    Returns ({recipe SPDXID: its scan}, names whose scan failed, names with no sources there)."""
    os.makedirs(scanner.scan_dir, exist_ok=True)
    todo: list[tuple[str, str]] = []
    no_dir: list[str] = []
    for sid in sorted(recipes, key=lambda s: recipes[s].spdx['name']):
        spdx = recipes[sid].spdx
        d = recipe_sources(sources_dir, spdx['name'], spdx.get('versionInfo', ''))
        if d:
            todo.append((sid, d))
        else:
            no_dir.append(spdx['name'])
    say(f'Scanning the sources of {len(todo)} recipes (results kept in {scanner.scan_dir}/) ...')
    scans: dict[str, Scan] = {}
    failed: list[str] = []
    reused, started = 0, time.monotonic()
    for n, (sid, d) in enumerate(todo, 1):
        spdx = recipes[sid].spdx
        info = idents.get(sid)
        purl = info.identity['purl'] if info and info.identity else None
        label = f'  [{n:>{len(str(len(todo)))}}/{len(todo)}] {spdx["name"]} {spdx.get("versionInfo", "")}'.rstrip()
        t = time.monotonic()
        path, was_reused = scan_recipe(scanner, d, spdx['name'], spdx.get('versionInfo', ''), purl)
        if not path:
            failed.append(spdx['name'])
            say(f'{label:<44} scan failed, skipped')
            continue
        scans[sid] = read_scan(path)
        reused += was_reused
        say(f'{label:<44} {scans[sid].files:>6} files  ' + ('reused' if was_reused else f'scanned in {elapsed(t)}'))
    say(f'  done in {elapsed(started)} ({len(scans) - reused} scanned, {reused} reused, {len(failed)} failed)')
    return scans, failed, no_dir
