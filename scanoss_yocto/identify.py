"""Which SCANOSS component each recipe is, and how sure that is."""

from __future__ import annotations

from collections import defaultdict

from typing import Mapping, cast

from .locations import main_download, parse_location, source_label
from .model import Candidate, Identification, Json, Level, Scan, SpdxPackage, YoctoPackage
from .purl import candidate_purl, component_name, exact_name, same_name, split_purl
from .sbom import annotate, purl_ref, sbom_purl
from .scan_results import CONFIRM_SHARE, component_share, top
from .sources import SourceRef

# How a recipe was identified. The first two confirm where the source comes from, so the
# component's PURL is written to the SBOM; for the others the PURL is built from the recipe.
LEVELS: dict[Level, str] = {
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
# A component the resolve API did not propose is accepted from the scan alone (level 'scan') when it
# matches at least this share of at least this many files (vendored files aside) and is named like the
# recipe. In the builds measured, the right upstream projects the API did not propose were above 75%;
# what must stay out (a kernel, a repackaging of python3, a recipe split over forks) was below 35% or had
# 1-3 files (meta layers, collections that copy the project).
NOT_PROPOSED_SHARE = 0.7
NOT_PROPOSED_MIN_FILES = 10


def candidates(result: Json | None) -> list[Candidate]:
    found = (result or {}).get('candidates') or []
    return [cast(Candidate, c) for c in found if isinstance(c, dict) and c.get('purl')]


def notes_of(c: Candidate) -> set[str]:
    return set(c.get('notes') or [])


def has_version(c: Candidate) -> bool:
    """True when SCANOSS knows a candidate in the recipe's version: the version matches (exactly, or
    approximately for '1.2+git…' versions) and the service did not say VERSION_NOT_FOUND. A candidate
    without it is the right project, but what SCANOSS knows about it (licenses) may be another version's."""
    return c.get('version_match') in ('exact', 'approximate') and 'VERSION_NOT_FOUND' not in notes_of(c)


def pick_identity(cands: list[Candidate], git: bool = False) -> tuple[Candidate, Level] | tuple[None, None]:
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


def identify(
    recipes: Mapping[str, YoctoPackage], resolved: Mapping[str, Json], refs: Mapping[str, SourceRef]
) -> dict[str, Identification]:
    """The identification of each recipe, from the resolve answer for its main source."""
    out: dict[str, Identification] = {}
    for id_, (sid, i, how) in sorted(refs.items(), key=lambda kv: (kv[1].recipe, kv[1].position)):
        result = resolved.get(id_)
        cands = candidates(result)
        download = recipes[sid].downloads[i]
        parsed = parse_location(download.get('downloadLocation') or '')
        identity, level = pick_identity(cands, git=bool(parsed and parsed.is_git))
        if i != main_download(recipes[sid]) and not identity:
            continue
        info = out.setdefault(sid, Identification())
        if i == main_download(recipes[sid]):
            info.identity, info.level, info.cands = identity, level, cands
            info.result, info.how, info.download = result, how, download
        elif identity:
            info.others.append((source_label(download), identity))
    return out


def confirm_by_scan(info: Identification, scan: Scan, name: str, version: str) -> Candidate | None:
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
    if info.identity or not scan.own_components:
        return None
    projects: defaultdict[str, list[tuple[str, int]]] = defaultdict(list)  # name -> [(component, files)]
    for c, k in top(scan.own_components, None):
        projects[component_name(c)].append((c, k))
    copies = max(projects.values(), key=lambda cs: (sum(k for _, k in cs), -len(cs[0][0])))
    proposed = {split_purl(c['purl'])[0]: c for c in info.cands}
    by_url = [c for c, _ in copies if c in proposed and (proposed[c].get('matched_by') in URL_MATCHES
                                                         or 'SOURCE_URL_MATCH' in notes_of(proposed[c]))]  # fmt: skip
    component = (by_url or [copies[0][0]])[0]
    n, m = component_share(scan, component)
    counted = scan.components if m == scan.files else scan.own_components
    n += sum(counted.get(c, 0) for c, _ in copies if c != component)
    if not m or n / m < CONFIRM_SHARE:
        return None
    identity = proposed.get(component)
    if not identity:
        share = CONFIRM_SHARE if exact_name(component, name) else NOT_PROPOSED_SHARE
        if m < NOT_PROPOSED_MIN_FILES or n / m < share or not same_name(component, name):
            return None
        identity = {'purl': component, 'version': version, 'matched_by': 'scan'}
    info.identity, info.level, info.scan_share = identity, 'scan', (n, m)
    return identity


def check_identity_scan(pkg: SpdxPackage, info: Identification | None, scan: Scan, now: str) -> bool:
    """Flag an identified recipe when its project matched less than half of the recipe's files
    (vendored files aside, see component_share) and another project matched more of them: the
    identification may be a mirror or simply wrong. A project is the identified component and its
    copies, the same name under another owner or host (gitlab/libinput/libinput and
    github/wayland-project/libinput). Recipes with fewer than NOT_PROPOSED_MIN_FILES files are not
    flagged. Returns True when flagged."""
    identity = info.identity if info else None
    if not identity:
        return False
    own = split_purl(identity['purl'])[0]
    n, m = component_share(scan, own)
    counted = scan.components if m == scan.files else scan.own_components

    def copy(c: str) -> bool:
        return c != own and component_name(c) == component_name(own)

    project = n + sum(k for c, k in counted.items() if copy(c))
    if not m or project / m >= CONFIRM_SHARE or m < NOT_PROPOSED_MIN_FILES:
        return False  # supported, or too few files to say
    if not any(k > project for c, k in counted.items() if c != own and not copy(c)):
        return False  # no other project has more of the recipe's files
    found = ', '.join(f'{c} ({k} files)' for c, k in top(counted)) or 'none'
    vendored = f' ({scan.files - m} files under vendored-dependency directories left out)' if m < scan.files else ''
    annotate(
        pkg,
        f'Check the identification: the source scan (told the recipe is {identity["purl"]}) matched it in only '
        f'{n} of {m} files{vendored}; top components: {found}',
        now,
    )
    return True


def describe_match(c: Candidate) -> str:
    names = {'md5': 'MD5', 'crc64': 'CRC64', 'url_rule': 'download URL', 'commit': 'commit in the URL',
             'name': 'name and version'}  # fmt: skip
    matched_by = c.get('matched_by')
    how = names.get(matched_by, matched_by) if matched_by else None
    flags = [f'matched by {how}', f'version {c.get("version_match") or "none"}']
    if c.get('name_match'):
        flags.append('name matches')
    return f'{candidate_purl(c)} ({", ".join(flags + sorted(notes_of(c)))})'


def resolution_note(info: Identification) -> str:
    """The annotation of a recipe's main source: what was looked up, the identification (or that
    there is none) and the other candidates SCANOSS returned."""
    identity, src = info.identity, source_label(info.download or {})
    if identity and info.level:
        note = f'Identified by SCANOSS as {candidate_purl(identity)}: {LEVELS[info.level]} (source {src}, {info.how})'
    else:
        note = f'Not identified by SCANOSS from {src} ({info.how}): no candidate is safe without the source scan'
    others = [c for c in info.cands if c is not identity]
    if others:
        total = (info.result or {}).get('total') or len(info.cands)
        note += f'; {"other " if identity else ""}candidates ({total} in total): '
        note += ', '.join(describe_match(c) for c in others)
    if identity and info.level == 'scan' and identity.get('matched_by') == 'scan':
        note += ('; not proposed by the resolve API: the source scan matched it in {} of {} files; the version is the '
                 "recipe's, as the scan names the component but not reliably its version").format(*info.scan_share)
    elif info.level == 'scan':
        note += '; confirmed by the source scan: {} of {} files'.format(*info.scan_share)
    return note


def apply_identity(entry: YoctoPackage, pkg: SpdxPackage, info: Identification | None, now: str) -> None:
    """Write a recipe's PURL into its SBOM package, and annotations that say how it was identified."""
    info = info or Identification()
    identity = info.identity
    is_origin = info.level in ORIGIN_LEVELS
    purl = sbom_purl(entry, identity if is_origin else None, info.level)
    if purl:
        refs = [r for r in pkg.get('externalRefs', []) if r['referenceType'] != 'purl']
        pkg['externalRefs'] = [*refs, purl_ref(purl)]
    if info.download is not None:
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
    if info.others:
        listed = ', '.join(f'{name}: {candidate_purl(c)}' for name, c in info.others)
        annotate(pkg, f'Other sources of this recipe identified by SCANOSS: {listed}', now)
