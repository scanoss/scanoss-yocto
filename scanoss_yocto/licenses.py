"""licenseConcluded: from SCANOSS license data, or the declared license when the scan confirms it."""

from __future__ import annotations

import re
from collections import Counter
from typing import Mapping

from .api import Api, fetch_licenses
from .expressions import (
    NO_LICENSE,
    families,
    license_expression,
    license_terms,
    valid_expression,
)
from .identify import HASH_MATCHES, has_version
from .locations import source_label
from .model import (
    Candidate,
    ExtractedLicenses,
    Identification,
    Json,
    SbomPackages,
    Scan,
    SpdxPackage,
    Verdict,
)
from .purl import candidate_purl, part_of, split_purl
from .sbom import annotate
from .scan_results import CONFIRM_SHARE, dominant, other_components, top


def license_candidates(cands: list[Candidate], identity: Candidate) -> list[Candidate]:
    """The components whose licenses may describe a recipe's source, identity first. When the
    identity was found by the file's hash, the other candidates found by that hash are the same
    file, so they follow (SCANOSS may have license data for one and not for another). Only those
    with the recipe's name (a collection that bundles the file has its own license) and with the
    recipe's version (has_version: another version may have another license). The identity is
    always asked; when it lacks the version, its answer is only recorded (see apply_licenses)."""
    if identity.get('matched_by') not in HASH_MATCHES:
        return [identity]
    own = split_purl(identity['purl'])[0].rsplit('/', 1)[-1].lower()

    def named_alike(c: Candidate) -> bool:  # the recipe's name, or the identity's with a distribution prefix (python-packaging)
        return bool(c.get('name_match')) or split_purl(c['purl'])[0].rsplit('/', 1)[-1].lower().endswith('-' + own)

    return [identity] + [c for c in cands if c is not identity and c.get('matched_by') in HASH_MATCHES and named_alike(c)
                         and has_version(c)]  # fmt: skip


def license_ids(item: Json | None) -> list[str]:
    """The license strings of one answer: the ids it lists, or its statement when that is an
    expression with OR / WITH. Empty when SCANOSS has no license data for the component."""
    statement = (item or {}).get('statement') or ''
    if re.search(r' (OR|WITH) ', statement) and valid_expression(statement):
        return [statement]
    return [lic['id'] for lic in (item or {}).get('licenses') or [] if isinstance(lic, dict) and lic.get('id')]


def other_version_reason(c: Candidate, item: Json | None) -> str | None:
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


def apply_licenses(
    out: SbomPackages, idents: Mapping[str, Identification], api: Api, extracted: ExtractedLicenses, now: str
) -> dict[str, str]:
    """Set licenseConcluded of each identified recipe from the first of its license candidates
    SCANOSS has licenses for, in the recipe's version. Licenses of another version are only
    recorded in an annotation. Returns {recipe SPDXID: 'license API (first candidate)' or
    'license API (other candidate)'}."""
    lookups = {
        sid: license_candidates(info.cands, info.identity) for sid, info in idents.items() if info.identity
    }
    if not lookups:
        return {}
    wanted = [(c['purl'], c.get('version') or '') for cands in lookups.values() for c in cands]
    answers = fetch_licenses(wanted, api)
    concluded: dict[str, str] = {}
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
                    f"({source_label(idents[sid].download or {})}) as the identified component {candidate_purl(cands[0])}, "
                    "which has no license data for the recipe's version"
                )
            annotate(pkg, note, now)
            concluded[sid] = f'license API ({"other" if k else "first"} candidate)'
            break
    return concluded


def judge_scan(scan: Scan, declared: str) -> Verdict:
    """What the scan of a recipe says about its declared license. status is:
    'confirmed'      one component matches at least half of the files and every license it
                     declares belongs to the recipe's declared license;
    'not_confirmed'  otherwise;
    'no_declared'    the recipe declares no license (NONE, NOASSERTION), nothing to confirm.
    'outside' lists the licenses that component declares beyond the recipe's, with file counts."""
    component, n = dominant(scan)
    by_component = scan.declared.get(component, Counter()) if component else Counter()
    declared_families = families(declared) - {'none', 'noassertion'}
    verdict = Verdict('no_declared', component, n, scan.files, sorted(by_component), outside=[])
    if declared not in NO_LICENSE and declared_families:
        verdict.outside = [(lic, k) for lic, k in top(by_component, None) if families(lic) - declared_families]
        confirmed = scan.files and n / scan.files >= CONFIRM_SHARE and by_component and not verdict.outside
        verdict.status = 'confirmed' if confirmed else 'not_confirmed'
    return verdict


def scan_note(scan: Scan, verdict: Verdict, declared: str) -> str:
    """The annotation with what the scan found in a recipe when it does not confirm the declared
    license (evidence, not a conclusion). It speaks of licenses only: whether the recipe is
    identified is said in the identification annotation, not here."""
    components = ', '.join(f'{c} ({n} files)' for c, n in top(scan.components)) or 'none'
    evidence = ', '.join(f'{lic} [{src}] ({n} files)' for (lic, src), n in top(scan.evidence)) or 'none'
    head = f'Source scan: {verdict.m} files'
    if verdict.status == 'no_declared':
        return (
            f'{head}; the recipe declares no license ({declared}), so nothing is concluded. '
            f'Components found in its sources: {components}'
        )
    if not verdict.dominant:
        licenses = 'No file matched a component'
    elif verdict.outside:
        outside = ', '.join(f'{lic} ({k} files)' for lic, k in verdict.outside[:5])
        licenses = (f'Licenses declared by the dominant component {verdict.dominant} ({verdict.n} of {verdict.m} files): '
                    f"{outside} (not within the recipe's declared license)")  # fmt: skip
    elif verdict.declared_by_dominant:
        licenses = (f'Licenses declared by the dominant component {verdict.dominant} ({verdict.n} of {verdict.m} files): '
                    f"{', '.join(verdict.declared_by_dominant)} (within the recipe's declared license, "
                    'but it matches too few files to confirm it)')  # fmt: skip
    else:
        licenses = f'The dominant component {verdict.dominant} ({verdict.n} of {verdict.m} files) declares no license'
    return f'{head}. {licenses}. Top components: {components}. Top license evidence: {evidence}'


def apply_scan(pkg: SpdxPackage, scan: Scan, now: str) -> Verdict:
    """Use the scan of a recipe on its license: when it confirms the declared license, and SCANOSS
    gave none, the declared license becomes licenseConcluded; otherwise only the evidence is
    recorded. A license the scan reports is never written. Returns the verdict."""
    verdict = judge_scan(scan, pkg['licenseDeclared'])
    if verdict.status != 'confirmed':
        annotate(pkg, scan_note(scan, verdict, pkg['licenseDeclared']), now)
        return verdict
    note = f'Confirmed by source scan: {verdict.dominant}, {verdict.n} of {verdict.m} files'
    if pkg['licenseConcluded'] == 'NOASSERTION':
        pkg['licenseConcluded'] = pkg['licenseDeclared']
        verdict.concluded = True
    else:
        note += ' (licenseConcluded from the SCANOSS license API kept)'
    annotate(pkg, note, now)
    return verdict


def note_other_components(
    pkg: SpdxPackage, scan: Scan, identity: Candidate | None, now: str, limit: int = 25
) -> int:
    """Annotate a recipe with the components the scan found in its sources besides itself.
    Returns how many, for an identified recipe (for one that is not, the list may include it)."""
    names = [pkg['name'], identity['purl'].rsplit('/', 1)[-1] if identity else '']
    others = other_components(scan, names)
    if not others:
        return 0
    listed = ', '.join(f'{c} ({n} files)' for c, n in others[:limit])
    listed += f', and {len(others) - limit} more' if len(others) > limit else ''
    share = f'{sum(n for _, n in others)} of {scan.files} files'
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
