"""The data the modules share: the parts of SPDX and SCANOSS JSON this tool uses, and its own classes."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Literal, NamedTuple, Tuple, TypedDict

Json = Dict[str, Any]  # a JSON object from outside whose content is checked where it is read

# ---------------------------------------------------------------- SPDX 2.2 JSON


class Checksum(TypedDict, total=False):
    algorithm: str
    checksumValue: str


class ExternalRef(TypedDict, total=False):
    referenceCategory: str
    referenceType: str
    referenceLocator: str


class Annotation(TypedDict):
    annotator: str
    annotationType: str
    annotationDate: str
    comment: str


class Relationship(TypedDict):
    spdxElementId: str
    relationshipType: str
    relatedSpdxElement: str


class ExtractedLicense(TypedDict, total=False):
    licenseId: str
    extractedText: str
    name: str


class VerificationCode(TypedDict, total=False):
    packageVerificationCodeValue: str


class SpdxPackage(TypedDict, total=False):
    SPDXID: str
    name: str
    versionInfo: str
    supplier: str
    downloadLocation: str
    filesAnalyzed: bool
    licenseDeclared: str
    licenseConcluded: str
    copyrightText: str
    homepage: str
    summary: str
    description: str
    comment: str
    checksums: list[Checksum]
    externalRefs: list[ExternalRef]
    annotations: list[Annotation]
    packageVerificationCode: VerificationCode


ExtractedLicenses = Dict[str, ExtractedLicense]  # by LicenseRef id
SbomPackages = Dict[str, SpdxPackage]  # the packages of the SBOM being written, by SPDXID

# ---------------------------------------------------------------- the Yocto image


@dataclass
class YoctoPackage:
    """One package of the Yocto SPDX: the image, a binary package or a recipe."""

    spdx: SpdxPackage
    kind: Literal['image', 'package', 'recipe'] = 'recipe'
    downloads: list[SpdxPackage] = field(default_factory=list)  # a recipe's sources, main one first


@dataclass
class Image:
    """What the Yocto SPDX says. Packages and recipes are keyed by their SPDXID."""

    name: str = ''
    id: str = ''
    packages: dict[str, YoctoPackage] = field(default_factory=dict)
    installed: list[str] = field(default_factory=list)  # the packages the image CONTAINS
    pkg_recipe: dict[str, str] = field(default_factory=dict)  # package -> the recipe it was GENERATED_FROM
    # (from, 'BUILD_DEPENDENCY_OF' | 'RUNTIME_DEPENDENCY_OF', to)
    deps: list[tuple[str, str, str]] = field(default_factory=list)
    extracted: ExtractedLicenses = field(default_factory=dict)  # custom licenses, as Yocto declares them


# ---------------------------------------------------------------- what SCANOSS answers


class Candidate(TypedDict, total=False):
    """A component the resolve API proposes for a source. 'purl' is always there (see candidates)."""

    purl: str
    name: str
    version: str
    version_match: str
    matched_by: str
    name_match: bool
    notes: list[str]


# How a recipe was identified; identify.LEVELS explains each one
Level = Literal['file+url', 'url', 'git-repo', 'file', 'scan']


@dataclass
class Identification:
    """Which component a recipe is, from the resolve answer for its main source."""

    identity: Candidate | None = None  # None: not identified
    level: Level | None = None  # set when identity is
    cands: list[Candidate] = field(default_factory=list)
    result: Json | None = None  # the whole answer
    how: str = ''  # what was looked up: where the MD5 comes from, or the URL
    download: SpdxPackage | None = None  # the main source
    others: list[tuple[str, Candidate]] = field(default_factory=list)  # (source name, component) of its other sources
    scan_share: tuple[int, int] = (0, 0)  # level 'scan': (files matched, files)


class LicenseFile(NamedTuple):
    """A license or notice file at the root of a release, and what SCANOSS detected in it."""

    file: str
    kind: str  # 'license file' or 'notice file'
    licenses: dict[str, list[str]]  # license -> the detectors that found it


class Detected(NamedTuple):
    """The root license files of a recipe's release."""

    files: list[LicenseFile]
    version: str | None  # set when SCANOSS answered for another version than the recipe's


# ---------------------------------------------------------------- what a source scan finds


@dataclass
class Scan:
    """What the scan of one recipe found. Each file counts for its first match. The own_ counts leave
    out the files under vendored-dependency directories (scan_results.VENDORED_DIRS)."""

    files: int = 0
    components: Counter[str] = field(default_factory=Counter)  # files per component
    own_files: int = 0
    own_components: Counter[str] = field(default_factory=Counter)
    # component -> the licenses it declares, with file counts
    declared: defaultdict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    # files per (license, where the scan saw it)
    evidence: Counter[Tuple[str, str]] = field(default_factory=Counter)


@dataclass
class KernelPatches:
    """What the build's kernel has that its original commit does not, and what the scan says of it."""

    commit: str
    new: list[str] = field(default_factory=list)  # files
    modified: list[str] = field(default_factory=list)  # files with added lines
    blocks: dict[str, str] = field(default_factory=dict)  # scanned part -> 'file lines 10-32'
    short_blocks: int = 0  # blocks of added lines too short to scan
    found: dict[str, list[str]] = field(default_factory=dict)  # component -> the files and blocks that match it
    licenses: dict[str, set[str]] = field(default_factory=dict)  # component -> the licenses it declares


@dataclass
class Verdict:
    """What the scan of a recipe says about its declared license (see licenses.judge_scan)."""

    status: Literal['confirmed', 'not_confirmed', 'no_declared']
    dominant: str | None  # the component that matches most files
    n: int  # the files it matches
    m: int  # the files scanned
    declared_by_dominant: list[str]
    outside: list[tuple[str, int]]  # licenses it declares beyond the recipe's, with file counts
    concluded: bool = False  # the declared license became licenseConcluded because of this scan
