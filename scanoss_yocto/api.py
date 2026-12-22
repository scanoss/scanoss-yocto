"""The SCANOSS API: the requests this tool makes and how a failure is reported."""

import http.client
import json
import sys
import urllib.error
import urllib.request

from .util import warn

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
    def redirect_request(self, *args):
        return None  # a redirect becomes an HTTP error: the API key is never sent elsewhere


def post_json(endpoint, payload, api_key, timeout=120):
    headers = {'Content-Type': 'application/json', 'User-Agent': 'scanoss-yocto', 'x-api-key': api_key}
    request = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), headers=headers, method='POST')
    with urllib.request.build_opener(_NoRedirects()).open(request, timeout=timeout) as r:
        return json.load(r)


def api_post(endpoint, payload, api_key, optional=False):
    """POST to the SCANOSS API and return its JSON object; stop with a clear message otherwise.
    optional: for data the SBOM can do without, warn and return None instead of stopping."""
    try:
        answer = post_json(endpoint, payload, api_key)
        problem = None if isinstance(answer, dict) else f'unexpected answer from {endpoint}'
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            problem = f'SCANOSS refused the request (HTTP {e.code} at {endpoint}): check SCANOSS_API_KEY and its access'
        else:
            problem = f'SCANOSS answered HTTP {e.code} at {endpoint}'
            if not optional:
                problem += '; nothing was written, run again later'
    except (OSError, http.client.HTTPException) as e:
        problem = f'SCANOSS is not reachable at {endpoint}: {e}'
    except ValueError:
        problem = f'unexpected answer from {endpoint}'
    if problem and optional:
        warn(problem)
        return None
    if problem:
        sys.exit(problem)
    return answer


def resolve_sources(sources, api_url, api_key):
    """Ask SCANOSS which components the sources are. Returns {source id: result with candidates}."""
    out = {}
    for start in range(0, len(sources), RESOLVE_BATCH):
        payload = {'sources': sources[start : start + RESOLVE_BATCH], 'max_candidates': RESOLVE_MAX_CANDIDATES}
        for result in api_post(api_url + RESOLVE_PATH, payload, api_key).get('results') or []:
            if isinstance(result, dict) and result.get('id'):
                out[result['id']] = result
    return out


def fetch_licenses(components, api_url, api_key):
    """Ask SCANOSS for the licenses of [(purl, version)]. Returns {(purl, version): answer}."""
    components, out = sorted(set(components)), {}
    for start in range(0, len(components), LICENSES_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in components[start : start + LICENSES_BATCH]]
        for item in api_post(api_url + LICENSES_PATH, {'components': batch}, api_key).get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out


def fetch_evidence(components, api_url, api_key):
    """Ask SCANOSS which licenses it detected in each file of [(purl, version)].
    Returns {(purl, version): answer}. These are annotations only: if the service fails, a warning
    says so and the SBOM is written without them ({})."""
    components, out = sorted(set(components)), {}
    for start in range(0, len(components), EVIDENCE_BATCH):
        batch = [{'purl': p, 'requirement': v} for p, v in components[start : start + EVIDENCE_BATCH]]
        answer = api_post(api_url + EVIDENCE_PATH, {'components': batch, 'search': EVIDENCE_SEARCH}, api_key, optional=True)
        if answer is None:
            warn('licenses detected in root license files are left out of the SBOM')
            return {}
        for item in answer.get('components') or []:
            if isinstance(item, dict) and item.get('purl'):
                out[(item['purl'], item.get('requirement') or '')] = item
    return out
