"""The SCANOSS API: the requests this tool makes and how a failure is reported."""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Iterable, Tuple

from .errors import ScanossYoctoError
from .model import Json
from .util import warn

Component = Tuple[str, str]  # (purl, version)

DEFAULT_API_URL = 'https://api.scanoss.com'
RESOLVE_PATH = '/v3/components/resolve'  # source file hash / URL -> candidate components
LICENSES_PATH = '/v3/licenses'  # component + version -> licenses
RESOLVE_BATCH = 500  # sources per resolve request (the service's limit)
RESOLVE_MAX_CANDIDATES = 20
LICENSES_BATCH = 200
EVIDENCE_PATH = '/v3/license/evidence'  # component + version -> licenses detected in each of its files
# When SCANOSS has no evidence for the version asked, it answers with the closest version it has
# (show_closest_lt) and, for a package (pypi, npm), with its source repository (show_related_results).
EVIDENCE_SEARCH = {'on_version_not_found': 'show_closest_lt', 'show_related_results': True}
EVIDENCE_BATCH = 20  # components per request: the answer lists every file with a license, it can be large


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any) -> None:
        return None  # a redirect becomes an HTTP error: the API key is never sent elsewhere


def post_json(endpoint: str, payload: Json, api_key: str, timeout: float = 120) -> Any:
    headers = {'Content-Type': 'application/json', 'User-Agent': 'scanoss-yocto', 'x-api-key': api_key}
    request = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), headers=headers, method='POST')
    with urllib.request.build_opener(_NoRedirects()).open(request, timeout=timeout) as r:
        return json.load(r)


@dataclass(frozen=True)
class Api:
    """Where the SCANOSS API is, and the key for it (left out of repr: it must never be printed)."""

    url: str
    key: str = field(repr=False)

    def post(self, path: str, payload: Json, optional: bool = False) -> Json:
        """POST to the API and return its JSON object; ScanossYoctoError with a clear message otherwise.
        optional: data the SBOM is written without when this fails (the caller catches the error)."""
        endpoint = self.url + path
        try:
            answer = post_json(endpoint, payload, self.key)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise ScanossYoctoError(
                    f'SCANOSS refused the request (HTTP {e.code} at {endpoint}): check SCANOSS_API_KEY and its access'
                ) from e
            outcome = '' if optional else '; nothing was written, run again later'
            raise ScanossYoctoError(f'SCANOSS answered HTTP {e.code} at {endpoint}{outcome}') from e
        except (OSError, http.client.HTTPException) as e:
            raise ScanossYoctoError(f'SCANOSS is not reachable at {endpoint}: {e}') from e
        except ValueError as e:
            raise ScanossYoctoError(f'unexpected answer from {endpoint}') from e
        if not isinstance(answer, dict):
            raise ScanossYoctoError(f'unexpected answer from {endpoint}')
        return answer


def resolve_sources(sources: list[dict[str, str]], api: Api) -> dict[str, Json]:
    """Ask SCANOSS which components the sources are. Returns {source id: result with candidates}."""
    out: dict[str, Json] = {}
    for start in range(0, len(sources), RESOLVE_BATCH):
        payload = {'sources': sources[start : start + RESOLVE_BATCH], 'max_candidates': RESOLVE_MAX_CANDIDATES}
        for result in api.post(RESOLVE_PATH, payload).get('results') or []:
            if isinstance(result, dict) and result.get('id'):
                out[result['id']] = result
    return out


def fetch_licenses(components: Iterable[Component], api: Api) -> dict[Component, Json]:
    """Ask SCANOSS for the licenses of [(purl, version)]. Returns {(purl, version): answer}."""
    wanted = sorted(set(components))
    out: dict[Component, Json] = {}
    for start in range(0, len(wanted), LICENSES_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in wanted[start : start + LICENSES_BATCH]]
        for item in api.post(LICENSES_PATH, {'components': batch}).get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out


def fetch_evidence(components: Iterable[Component], api: Api) -> dict[Component, Json]:
    """Ask SCANOSS which licenses it detected in each file of [(purl, version)].
    Returns {(purl, version): answer}. These are annotations only: if the service fails, a warning
    says so and the SBOM is written without them ({})."""
    wanted = sorted(set(components))
    out: dict[Component, Json] = {}
    for start in range(0, len(wanted), EVIDENCE_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in wanted[start : start + EVIDENCE_BATCH]]
        try:
            answer = api.post(EVIDENCE_PATH, {'components': batch, 'search': EVIDENCE_SEARCH}, optional=True)
        except ScanossYoctoError as e:
            warn(str(e))
            warn('licenses detected in root license files are left out of the SBOM')
            return {}
        for item in answer.get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out
