"""What the patches of a build add to the Linux kernel: the build's kernel sources against the commit they start from.

The kernel is not scanned whole (see run.scan_sources). Its patches are not read either: what counts is the code that
ends up in the build, whichever layer or machine it comes from. git compares it with the clone Yocto keeps in DL_DIR.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from collections import defaultdict
from typing import Any, Mapping

from .errors import ScanossYoctoError
from .locations import git_commit, main_download, parse_location
from .model import KernelPatches, SpdxPackage, YoctoPackage
from .purl import split_purl
from .sbom import annotate
from .scan_results import first_match
from .scanner import unpacked
from .util import file_sha1

# A block of added lines shorter than this is not scanned: in our tests none of 6 or 8 lines was recognised
# (10 lines: 17%, 15: 70%, 20: 93%, 30: all).
MIN_BLOCK_LINES = 8


def original_sources(entry: YoctoPackage, downloads_dir: str | None) -> tuple[str, str]:
    """(git directory, commit) the kernel recipe starts from: Yocto's clone, <DL_DIR>/git2/<host>.<path with dots>."""
    main = main_download(entry)
    location = entry.downloads[main].get('downloadLocation') if main is not None else None
    commit, parsed = git_commit(location), parse_location(location or '')
    if not commit or not parsed:
        raise ScanossYoctoError('the SPDX gives no git commit for its source')
    if not downloads_dir:
        raise ScanossYoctoError("give the build's DL_DIR with --downloads")
    host, path = parsed.url.netloc.rsplit('@', 1)[-1], parsed.url.path.rsplit('@', 1)[0]
    name = re.sub(r'[()\s]', '_', re.sub(r'[/*]', '.', host.replace(':', '.') + path)).lstrip('.')
    git_dir = os.path.join(downloads_dir, 'git2', name)
    if not os.path.isdir(git_dir):
        raise ScanossYoctoError(f'its git clone, git2/{name}, is not in --downloads')
    return git_dir, commit


def git(git_dir: str, *args: str, work_tree: str | None = None, index: str | None = None) -> bytes:
    """The output of a git command that only reads the clone: the index is a file of our own."""
    # It runs in work_tree, so git_dir must be absolute. A partial clone must not start downloading, and the
    # user's git settings must not change the output.
    env = {**os.environ, 'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_CONFIG_GLOBAL': os.devnull}
    if index:
        env['GIT_INDEX_FILE'] = index
    cmd = ['git', f'--git-dir={os.path.abspath(git_dir)}', *([f'--work-tree={work_tree}'] if work_tree else []), *args]
    try:
        return subprocess.run(cmd, check=True, capture_output=True, env=env, cwd=work_tree).stdout
    except FileNotFoundError:
        raise ScanossYoctoError('git is not installed or not in PATH') from None
    except subprocess.CalledProcessError as e:
        error = e.stderr.decode(errors='replace').strip().splitlines()
        raise ScanossYoctoError(f'git {args[0]} failed: {error[-1] if error else e.returncode}') from e


def kernel_root(src_dir: str, git_dir: str, commit: str) -> str:
    """The directory of the extracted sources that holds the kernel: the one with most of the entries at the top of
    the commit. Yocto archives put it one level down, next to the recipe's own files."""
    top = set(git(git_dir, 'ls-tree', '--name-only', '-z', commit).decode(errors='surrogateescape').split('\0')) - {''}
    found = {src_dir: 0}
    for directory, subdirs, files in os.walk(src_dir):
        found[directory] = len(top.intersection([*subdirs, *files]))
        if os.path.relpath(directory, src_dir).count(os.sep) >= 1:
            subdirs.clear()  # two levels are enough
    root = max(found, key=lambda d: found[d])
    if found[root] < len(top) / 4:  # an archive with only the compiled sources lacks some
        raise ScanossYoctoError('its sources do not look like that commit')
    return root


def verification_code(directory: str) -> str:
    """The SPDX package verification code of a directory: the SHA1 of its files' SHA1s, sorted."""
    paths = (os.path.join(root, name) for root, _, names in os.walk(directory) for name in names)
    return hashlib.sha1(''.join(sorted(map(file_sha1, paths))).encode(), usedforsecurity=False).hexdigest()


def check_sources(source: str, src_dir: str, recipe: SpdxPackage) -> None:
    """Stop when the archive is not the one this image was built from. Machines that share a build directory also
    share the folder of the archives: each build replaces the kernel's with its own, with other patches."""
    expected = recipe.get('packageVerificationCode', {}).get('packageVerificationCodeValue')
    if expected and os.path.isfile(source) and verification_code(src_dir) != expected:
        raise ScanossYoctoError('the sources under --sources are not the ones of this image (another machine or build '
                                'replaced them?); run this script before the next build')  # fmt: skip


def added_blocks(diff: str) -> list[tuple[str, int, list[str]]]:
    """[(file, first line, the lines)] of every run of added lines, from a diff without context (-U0)."""
    blocks: list[tuple[str, int, list[str]]] = []
    lines, i, path = diff.split('\n'), 0, ''
    while i < len(lines):
        header = re.match(r'@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', lines[i])
        if lines[i].startswith('+++ '):
            path = lines[i][len('+++ b/') :].rstrip('\t')
        i += 1
        if header:  # its lines are counted, not guessed: an added line can look like a header
            removed, first, added = int(header[1] or 1), int(header[2]), int(header[3] or 1)
            i += removed
            i += i < len(lines) and lines[i].startswith('\\')  # '\ No newline at end of file'
            if added:
                blocks.append((path, first, [line[1:] for line in lines[i : i + added]]))
            i += added
    return blocks


def collect_changes(
    recipe: SpdxPackage, source: str, git_dir: str, commit: str, out_dir: str, tmp_dir: str | None = None
) -> KernelPatches:
    """Write into out_dir what the kernel sources (an archive or a directory) add to the commit: every new file, and
    one small file per block of lines added to an existing one. The scanner recognises added code only on its own:
    inside its file, the rest of the kernel hides it."""
    changes = KernelPatches(commit)
    with unpacked(source, tmp_dir) as src_dir, tempfile.TemporaryDirectory(prefix='scanoss-yocto-', dir=tmp_dir) as work:
        check_sources(source, src_dir, recipe)
        root, index = os.path.abspath(kernel_root(src_dir, git_dir, commit)), os.path.join(os.path.abspath(work), 'index')
        git(git_dir, 'read-tree', commit, index=index)
        new = git(git_dir, 'ls-files', '--others', '-z', work_tree=root, index=index)
        for path in sorted(new.decode(errors='surrogateescape').split('\0')):
            # Hidden files and directories that are not in the commit are the build's own (.kernel-meta, .config)
            if path and not path.endswith('/') and not any(part.startswith('.') for part in path.split('/')):
                changes.new.append(path)
                with open(os.path.join(root, path), 'rb') as f:
                    write_part(out_dir, path, f.read())
        diff = git(git_dir, '-c', 'core.fileMode=false', '-c', 'core.quotePath=false', 'diff', '-U0', '--no-color',
                   '--no-ext-diff', '--no-textconv', '--no-renames', '--diff-filter=M', '--src-prefix=a/',
                   '--dst-prefix=b/', work_tree=root, index=index)  # fmt: skip
    for path, first, lines in added_blocks(diff.decode(errors='surrogateescape')):
        if path not in changes.modified:
            changes.modified.append(path)
        if len(lines) < MIN_BLOCK_LINES:
            changes.short_blocks += 1
            continue
        last = first + len(lines) - 1
        part = f'{path}.added-{first}-{last}{os.path.splitext(path)[1]}'
        changes.blocks[part] = f'{path} lines {first}-{last}'
        write_part(out_dir, part, ('\n'.join(lines) + '\n').encode(errors='surrogateescape'))
    return changes


def write_part(out_dir: str, path: str, content: bytes) -> None:
    target = os.path.join(out_dir, path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, 'wb') as f:
        f.write(content)


def read_matches(changes: KernelPatches, results: Mapping[str, Any]) -> None:
    """Record which component each scanned part matches, and the licenses that component declares."""
    found: defaultdict[str, list[str]] = defaultdict(list)
    for part in sorted(results):
        match = first_match(results[part])
        if match:
            component = split_purl(match['purl'][0])[0]
            found[component].append(changes.blocks.get(part, part))
            changes.licenses.setdefault(component, set()).update(
                x['name'] for x in match.get('licenses') or [] if x.get('name') and x.get('source') == 'component_declared'
            )
    changes.found = dict(sorted(found.items(), key=lambda item: (-len(item[1]), item[0])))


def note_kernel_patches(pkg: SpdxPackage, changes: KernelPatches, now: str, limit: int = 25) -> None:
    """Annotate the kernel recipe with what its patches add and where that code is known from. Evidence only: it
    changes neither the recipe's identification nor its license."""
    head = f'Kernel patches: compared with its original commit {changes.commit}, this kernel'
    if not changes.new and not changes.modified:
        annotate(pkg, f'{head} has no new files and no added lines', now)
        return
    scanned = len(changes.new) + len(changes.blocks)
    short = f'; shorter than {MIN_BLOCK_LINES} lines, not scanned: {changes.short_blocks}' if changes.short_blocks else ''
    annotate(pkg, f'{head} has {len(changes.new)} new and {len(changes.modified)} modified files (blocks of added lines '
                  f'scanned: {len(changes.blocks)}{short}). New files: {listed(changes.new, limit)}. Modified files: {listed(changes.modified, limit)}', now)  # fmt: skip
    matched = sum(len(parts) for parts in changes.found.values())
    unknown = (f'New files and blocks that match no component: {scanned - matched} of {scanned} (your own code, code SCANOSS '
               'does not know, or too short to be recognised: blocks under 20 lines may not be)')  # fmt: skip
    if not changes.found:
        annotate(pkg, f'No code from other components found in what the kernel patches add. {unknown}', now)
        return
    components = '; '.join(
        f'{component} ({", ".join(sorted(changes.licenses[component])) or "no license declared"}): {listed(parts, limit)}'
        for component, parts in list(changes.found.items())[:limit]
    )
    more = f'; and {len(changes.found) - limit} more components' if len(changes.found) > limit else ''
    rest = f'. {unknown}' if scanned > matched else ''
    annotate(pkg, f'Code from other components found in what the kernel patches add: {components}{more}{rest}', now)


def listed(names: list[str], limit: int) -> str:
    more = f' and {len(names) - limit} more' if len(names) > limit else ''
    return (', '.join(names[:limit]) or 'none') + more
