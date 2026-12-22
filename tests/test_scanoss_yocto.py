"""Unit tests for scanoss-yocto.py (no network beyond a local mock HTTP server on 127.0.0.1, no scanoss-py).

Usage: python3 tests/test_scanoss_yocto.py [path/to/scanoss-yocto.py]
"""
import importlib
import os
import pkgutil
import sys
from dataclasses import replace

SCRIPT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1
                         else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scanoss-yocto.py'))
sys.path.insert(0, os.path.dirname(SCRIPT))
MODULES = [importlib.import_module(f'scanoss_yocto.{m.name}') for m in pkgutil.iter_modules(
    [os.path.join(os.path.dirname(SCRIPT), 'scanoss_yocto')])]


class Names:
    """Every function and constant of the package by its name, wherever it is defined."""

    def __getattr__(self, name):
        return next(vars(m)[name] for m in MODULES if name in vars(m))

    def __setattr__(self, name, value):  # changed in every module that has it
        for m in MODULES:
            if name in vars(m):
                setattr(m, name, value)


sy = Names()

failures = []
checks = [0]


def check(name, got, want):
    checks[0] += 1
    if got != want:
        failures.append(f'{name}: got {got!r}, want {want!r}')



def get_purl(pkg):
    """The PURL of an SBOM package (its 'purl' external reference), or None."""
    return next((r['referenceLocator'] for r in pkg.get('externalRefs', []) if r['referenceType'] == 'purl'), None)


def lexpr(ids, declared, extracted):
    """License strings from SCANOSS -> the expression written to the SBOM (terms, then expression)."""
    return sy.license_expression(sy.license_terms(ids, extracted), declared)


def exit_of(fn, *a, **kw):
    """The message a call stops the run with (ScanossYoctoError), or None when it returns."""
    try:
        fn(*a, **kw)
    except sy.ScanossYoctoError as e:
        return str(e)
    return None


def scan_recipe(command, source, scan_dir, name, version='', identify_purl=None, tmp_dir=None, scanner='scanoss-py'):
    """scan_recipe with a scanner made of these."""
    return sy.scan_recipe(sy.Scanner(command, scan_dir, tmp_dir, scanner), source, name, version, identify_purl)


# split_purl
check('split github', sy.split_purl('pkg:github/zeromq/libzmq@v4.3.5'), ('pkg:github/zeromq/libzmq', 'v4.3.5'))
check('split npm scope', sy.split_purl('pkg:npm/@babel/core@7.0.0'), ('pkg:npm/@babel/core', '7.0.0'))
check('split npm scope noversion', sy.split_purl('pkg:npm/@babel/core'), ('pkg:npm/@babel/core', ''))
check('split qualifiers', sy.split_purl('pkg:github/A/B@1?x=y'), ('pkg:github/a/b', '1'))

# local_id / is_host_tool
check('local id strips docref', sy.local_id('DocumentRef-recipe-avahi:SPDXRef-Recipe-avahi'), 'SPDXRef-Recipe-avahi')
check('local id sanitizes', sy.local_id('SPDXRef-Package-libstdc++6'), 'SPDXRef-Package-libstdc--6')
check('host tool native', sy.is_host_tool('autoconf-native'), True)
check('host tool cross', sy.is_host_tool('gcc-cross-arm'), True)
check('host tool target', sy.is_host_tool('gnutls'), False)

# license_expression / normalize_id (needs the SPDX list next to the script)
assert sy.spdx_ids()[0], 'spdx-licenses.json missing next to the script'
ex = {}
check('lic plain', lexpr(['MIT', 'BSD-2-Clause'], '', ex), 'BSD-2-Clause AND MIT')
check('lic noassertion skipped', lexpr(['MIT', 'NOASSERTION', 'NONE', ''], '', ex), 'MIT')
check('lic all noassertion', lexpr(['NOASSERTION'], '', ex), 'NOASSERTION')
check('lic expression kept', lexpr(['MIT OR Apache-2.0'], '', ex), '(MIT OR Apache-2.0)')
check('lic unknown id -> ref', lexpr(['BeOpen'], '', ex), 'LicenseRef-scanoss-BeOpen')
check('lic bzip2 not an id', lexpr(['bzip2'], '', ex), 'LicenseRef-scanoss-bzip2')
check('lic custom -> ref', lexpr(['Some Custom License'], '', ex),
      'LicenseRef-scanoss-Some-Custom-License')
check('lic ref registered', ex['LicenseRef-scanoss-Some-Custom-License']['name'], 'Some Custom License')
check('lic deprecated', lexpr(['GPL-3.0-with-GCC-exception'], '', ex),
      '(GPL-3.0-only WITH GCC-exception-3.1)')
check('SCANOSS id kept as returned, declared or-later',
      lexpr(['GPL-2.0', 'LGPL-2.1'], 'GPL-2.0-or-later AND LGPL-2.1-or-later', ex), 'GPL-2.0 AND LGPL-2.1')
check('SCANOSS id kept as returned, declared only', lexpr(['GPL-2.0'], 'GPL-2.0-only', ex), 'GPL-2.0')
check('ambiguous no declared -> kept', lexpr(['GPL-2.0'], '', ex), 'GPL-2.0')
check('ambiguous other family declared -> kept', lexpr(['GPL-2.0'], 'MIT', ex), 'GPL-2.0')
check('OR declared kept', lexpr(['Apache-2.0', 'BSD-3-Clause'], 'Apache-2.0 OR BSD-3-Clause', ex),
      'Apache-2.0 OR BSD-3-Clause')
check('subset of declared kept', lexpr(['MIT'], 'MIT OR Apache-2.0', ex), 'MIT OR Apache-2.0')
check('extra beyond declared -> AND', lexpr(['MIT', 'GPL-2.0-only'], 'MIT', ex), 'GPL-2.0-only AND MIT')
check('terms: sorted, valid, without NOASSERTION', sy.license_terms(['MIT', 'NONE', 'BSD-2-Clause', 'MIT', ''], ex),
      ['BSD-2-Clause', 'MIT'])
check('expression: no terms', sy.license_expression([], 'MIT'), 'NOASSERTION')

# deprecated ids and DocumentRef prefixes in a declared license (was modern_license)
check('modern in expr', sy.declared_expression('GPL-2.0-or-later AND GPL-3.0-with-autoconf-exception', ex),
      'GPL-2.0-or-later AND (GPL-3.0-only WITH Autoconf-exception-3.0)')
check('modern strips docref', sy.declared_expression('GPL-2.0-only AND DocumentRef-recipe-busybox:LicenseRef-bzip2-1.0.4', ex),
      'GPL-2.0-only AND LicenseRef-bzip2-1.0.4')

# read_yocto on a tiny graph: image CONTAINS pkg GENERATED_FROM recipe; build dep; runtime dep; source file
docs = [
    {'name': 'example-image.rootfs-1', 'packages': [{'SPDXID': 'SPDXRef-Image-x', 'name': 'example-image'}],
     'relationships': [{'spdxElementId': 'SPDXRef-Image-x', 'relationshipType': 'CONTAINS',
                        'relatedSpdxElement': 'DocumentRef-a:SPDXRef-Package-a'}]},
    {'name': 'a', 'packages': [{'SPDXID': 'SPDXRef-Package-a', 'name': 'a', 'licenseDeclared': 'MIT'}],
     'relationships': [{'spdxElementId': 'SPDXRef-Package-a', 'relationshipType': 'GENERATED_FROM',
                        'relatedSpdxElement': 'DocumentRef-recipe-a:SPDXRef-Recipe-a'}]},
    {'name': 'recipe-a', 'packages': [{'SPDXID': 'SPDXRef-Recipe-a', 'name': 'a', 'versionInfo': '1'},
                                      {'SPDXID': 'SPDXRef-Download-a-1', 'name': 'a-source-1',
                                       'downloadLocation': 'https://github.com/o/a/releases/download/v1/a-1.tar.gz'}],
     'files': [{'SPDXID': 'SPDXRef-SourceFile-a-1', 'fileName': 'src/a.c',
                'checksums': [{'algorithm': 'SHA1', 'checksumValue': 'ABC'}]}],
     'relationships': [{'spdxElementId': 'DocumentRef-dependency-recipe-b:SPDXRef-Recipe-b',
                        'relationshipType': 'BUILD_DEPENDENCY_OF', 'relatedSpdxElement': 'SPDXRef-Recipe-a'},
                       {'spdxElementId': 'DocumentRef-dependency-recipe-b-native:SPDXRef-Recipe-b-native',
                        'relationshipType': 'BUILD_DEPENDENCY_OF', 'relatedSpdxElement': 'SPDXRef-Recipe-a'}]},
    {'name': 'recipe-b', 'packages': [{'SPDXID': 'SPDXRef-Recipe-b', 'name': 'b'},
                                      {'SPDXID': 'SPDXRef-Download-b-1', 'name': 'b-source-1',
                                       'downloadLocation': 'https://builder:s3cr3t-tok@internal.example/src/b-1.tar.gz'}],
     'relationships': []},
    {'name': 'recipe-b-native', 'packages': [{'SPDXID': 'SPDXRef-Recipe-b-native', 'name': 'b-native'}], 'relationships': []},
    {'name': 'runtime-a', 'relationships': [
        {'spdxElementId': 'DocumentRef-runtime-dependency-c:SPDXRef-Package-c', 'relationshipType': 'RUNTIME_DEPENDENCY_OF',
         'relatedSpdxElement': 'DocumentRef-package-a:SPDXRef-Package-a'}]},
]
image = sy.read_yocto(docs)
check('read_yocto keys', sorted(vars(image)), ['deps', 'extracted', 'id', 'installed', 'name', 'packages', 'pkg_recipe'])
check('image name', image.name, 'example-image.rootfs-1')
check('image id', image.id, 'SPDXRef-Image-x')
check('installed', image.installed, ['SPDXRef-Package-a'])
check('pkg->recipe', image.pkg_recipe, {'SPDXRef-Package-a': 'SPDXRef-Recipe-a'})
check('deps', sorted(image.deps), sorted([
    ('SPDXRef-Recipe-b', 'BUILD_DEPENDENCY_OF', 'SPDXRef-Recipe-a'),
    ('SPDXRef-Recipe-b-native', 'BUILD_DEPENDENCY_OF', 'SPDXRef-Recipe-a'),
    ('SPDXRef-Package-c', 'RUNTIME_DEPENDENCY_OF', 'SPDXRef-Package-a')]))
check('package kinds', {sid: e.kind for sid, e in image.packages.items()}, {
    'SPDXRef-Image-x': 'image', 'SPDXRef-Package-a': 'package', 'SPDXRef-Recipe-a': 'recipe', 'SPDXRef-Recipe-b': 'recipe',
    'SPDXRef-Recipe-b-native': 'recipe'})
check('recipe downloads', [d['name'] for d in image.packages['SPDXRef-Recipe-a'].downloads], ['a-source-1'])
pkg = sy.out_package(image.packages['SPDXRef-Recipe-a'], {})
check('recipe has no purl until resolved', get_purl(pkg), None)
check('recipe download location kept', pkg['downloadLocation'], 'https://github.com/o/a/releases/download/v1/a-1.tar.gz')
pkg = sy.out_package(image.packages['SPDXRef-Recipe-b'], {})
check('download location with credentials not written', pkg['downloadLocation'], 'NOASSERTION')
check('no credentials anywhere in the package', 's3cr3t' in repr(pkg), False)
check('credentials: user only', sy.location_has_credentials('https://tok@github.com/o/r/a.tar.gz'), True)
check('credentials: git+ssh user', sy.location_has_credentials('git+ssh://git@github.com/o/r.git@abc'), True)
check('credentials: none', sy.location_has_credentials('git+https://github.com/o/r.git@abc;protocol=https'), False)

# parse_location
u, params, is_git = sy.parse_location('git+https://github.com/o/r.git@abc;protocol=https;branch=m')
check('location git+', (u.scheme, u.hostname, u.path, params, is_git),
      ('https', 'github.com', '/o/r.git@abc', {'protocol': 'https', 'branch': 'm'}, True))
u, params, is_git = sy.parse_location('gitsm+https://github.com/o/r.git@abc;protocol=https')
check('location gitsm+', (u.scheme, u.hostname, u.path, params, is_git),
      ('https', 'github.com', '/o/r.git@abc', {'protocol': 'https'}, True))
u, params, is_git = sy.parse_location('https://h/a/b-1.tar.gz;name=b')
check('location plain', (u.scheme, u.hostname, u.path, params, is_git), ('https', 'h', '/a/b-1.tar.gz', {'name': 'b'}, False))
check('location git scheme', sy.parse_location('git://git.yoctoproject.org/opkg-utils')[2], True)
check('location malformed port', sy.parse_location('https://h:port/a.tar.gz'), None)

# top: the most frequent first, ties in alphabetical order whatever the insertion order
check('top: ties alphabetical', sy.top(sy.Counter({'pkg:b': 2, 'pkg:c': 3, 'pkg:a': 2})), [('pkg:c', 3), ('pkg:a', 2), ('pkg:b', 2)])
check('top: same for another insertion order', sy.top(sy.Counter({'pkg:a': 2, 'pkg:b': 2, 'pkg:c': 3})),
      [('pkg:c', 3), ('pkg:a', 2), ('pkg:b', 2)])
check('top: default 5', sy.top(sy.Counter({c: 1 for c in 'gfedcba'})), [(c, 1) for c in 'abcde'])
check('top: k', sy.top(sy.Counter({'z': 1, 'y': 1, 'x': 1}), 1), [('x', 1)])
check('top: all', len(sy.top(sy.Counter({c: 1 for c in 'gfedcba'}), None)), 7)
check('top: tuple keys', sy.top(sy.Counter({('MIT', 'b'): 1, ('MIT', 'a'): 1})), [(('MIT', 'a'), 1), (('MIT', 'b'), 1)])
check('dominant: tie is the first alphabetically',
      sy.dominant(sy.Scan(components=sy.Counter({'pkg:github/z/z': 2, 'pkg:github/a/a': 2}))), ('pkg:github/a/a', 2))
check('dominant: nothing matched', sy.dominant(sy.Scan(components=sy.Counter())), (None, 0))

# ---------------------------------------------------------------- local HTTP mock (resolve + licenses services)
import contextlib  # noqa: E402
import shutil  # noqa: E402
import tarfile  # noqa: E402
shutil_which = shutil.which
import hashlib  # noqa: E402
import http.server  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import socket  # noqa: E402
import tempfile  # noqa: E402
from shutil import rmtree as shutil_rmtree  # noqa: E402
import threading  # noqa: E402



class Mock(http.server.BaseHTTPRequestHandler):
    requests = []  # (method, path, headers, body)
    status = 200  # status for the resolve endpoint
    answers = {}  # source id -> candidates
    lic_status = 200  # status for /v3/licenses
    licenses = {}  # (purl, requirement) -> item fields
    ev_status = 200  # status for /v3/license/evidence
    evidence = {}  # (purl, requirement) -> item fields of /v3/license/evidence
    raw_body = None  # when set: the body of every 200 answer, as is

    def log_message(self, *a):
        pass

    def answer(self, status, out=None):
        self.send_response(status)
        if out is not None:
            self.send_header('Content-Type', 'application/json')
        self.end_headers()
        if out is not None:
            self.wfile.write(out if isinstance(out, bytes) else json.dumps(out).encode())

    def do_GET(self):
        Mock.requests.append(('GET', self.path, dict(self.headers), None))
        self.answer(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        Mock.requests.append(('POST', self.path, dict(self.headers), body))
        if self.path.startswith('/redirect-ok'):
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}{self.path[len("/redirect-ok"):]}')
            self.end_headers()
            return
        if self.path not in ('/v3/licenses', '/v3/components/resolve', '/v3/license/evidence'):
            return self.answer(404)
        status = {'/v3/licenses': Mock.lic_status, '/v3/license/evidence': Mock.ev_status}.get(self.path, Mock.status)
        if status != 200:
            return self.answer(status)
        if Mock.raw_body is not None:
            return self.answer(200, Mock.raw_body)
        if self.path == '/v3/license/evidence':
            items = [{'purl': c['purl'], 'requirement': c['requirement'], **Mock.evidence.get(
                (c['purl'], c['requirement']), {'info_code': 'NO_INFO', 'info_message': 'No license evidence found'})}
                for c in body['components']]
            return self.answer(200, {'components': items})
        if self.path == '/v3/licenses':
            items = []
            for c in reversed(body['components']):  # not in request order: match by purl + requirement
                key = (c['purl'], c['requirement'])
                items.append({'purl': c['purl'], 'requirement': c['requirement'], **Mock.licenses.get(
                    key, {'version': c['requirement'], 'info_code': 'NO_INFO', 'info_message': 'License info not found'})})
            return self.answer(200, {'components': items, 'status': {'status': 'SUCCEEDED_WITH_WARNINGS', 'message': 'x'}})
        results = [
            {'id': s['id'], 'candidates': Mock.answers.get(s['id'], []),
             'info_code': None if Mock.answers.get(s['id']) else 'NO_MATCH'}
            for s in body['sources']
        ]
        self.answer(200, {'results': results, 'status': {'status': 'SUCCESS', 'message': 'ok'}})


server = http.server.HTTPServer(('127.0.0.1', 0), Mock)
threading.Thread(target=server.serve_forever, daemon=True).start()
BASE = f'http://127.0.0.1:{server.server_port}'
with socket.socket() as s_:
    s_.bind(('127.0.0.1', 0))
    CLOSED = f'http://127.0.0.1:{s_.getsockname()[1]}'  # nothing listens here once the socket is closed


def stderr_of(fn, *a, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        value = fn(*a, **kw)
    return value, buf.getvalue()


def dl(location, sha256=None, md5=None, name='x-source-1'):
    checks = []
    if md5:
        checks.append({'algorithm': 'MD5', 'checksumValue': md5})
    if sha256:
        checks.append({'algorithm': 'SHA256', 'checksumValue': sha256.upper()})
    return {'SPDXID': 'SPDXRef-Download-' + name, 'name': name, 'downloadLocation': location, 'checksums': checks}


# ---------------------------------------------------------------- B1: source files and MD5
check('fname url', sy.source_filename('https://ftp.gnu.org/gnu/bash/bash-3.2.57.tar.gz'), 'bash-3.2.57.tar.gz')
check('fname params stripped', sy.source_filename('https://h/a/b-1.tar.gz;name=b;subdir=x'), 'b-1.tar.gz')
check('fname downloadfilename', sy.source_filename('https://h/get?id=3;downloadfilename=foo-1.2.tgz'), 'foo-1.2.tgz')
check('fname downloadfilename no traversal', sy.source_filename('https://h/x;downloadfilename=../../etc/p'), 'p')
check('fname crate', sy.source_filename('crate://crates.io/asn1/0.15.5'), 'asn1-0.15.5.crate')
check('fname git', sy.source_filename('git+https://github.com/o/r.git@abc;protocol=https'), None)
check('fname ssh', sy.source_filename('git+ssh://git.example.com/fw/m.git@abc'), None)

check('fname gitsm', sy.source_filename('gitsm+https://github.com/o/r.git@abc;protocol=https'), None)
check('label: file name', sy.source_label(dl('https://h/a/b-1.tar.gz;name=b')), 'b-1.tar.gz')
check('label: git source -> download name', sy.source_label(dl('git+https://github.com/o/r.git@abc')), 'x-source-1')

tmp = tempfile.mkdtemp()
dl_dir = os.path.join(tmp, 'dl')
os.makedirs(dl_dir)
payload = b'zeromq source tarball\n' * 100
md5_hex, sha_hex = hashlib.md5(payload).hexdigest(), hashlib.sha256(payload).hexdigest()
with open(os.path.join(dl_dir, 'zeromq-4.3.5.tar.gz'), 'wb') as f:
    f.write(payload)
z_loc = 'http://github.com/zeromq/libzmq/releases/download/v4.3.5/zeromq-4.3.5.tar.gz'
check('md5 from file', sy.source_md5(dl(z_loc, sha_hex), dl_dir), (md5_hex, 'MD5 of zeromq-4.3.5.tar.gz'))
check('md5 from file, honours downloadfilename',
      sy.source_md5(dl('https://h/get;downloadfilename=zeromq-4.3.5.tar.gz', sha_hex), dl_dir)[0], md5_hex)
check('md5 from spdx when file missing', sy.source_md5(dl('https://h/missing-1.tar.gz', 'aa', md5='AB' * 16), dl_dir),
      ('ab' * 16, 'MD5 recorded in the Yocto SPDX'))
got, err = stderr_of(sy.source_md5, dl(z_loc, 'ff' * 32, md5='cd' * 16), dl_dir)
check('file with other sha256 ignored -> spdx md5', got[0], 'cd' * 16)
check('file with other sha256 warns', 'SHA256 differs' in err, True)
check('no file no md5', sy.source_md5(dl('https://h/missing-1.tar.gz', 'aa'), dl_dir)[0], None)
check('no downloads dir: spdx md5', sy.source_md5(dl(z_loc, sha_hex, md5='cd' * 16)), ('cd' * 16, 'MD5 recorded in the Yocto SPDX'))
check('no downloads dir, no md5', sy.source_md5(dl(z_loc, sha_hex)), (None, 'no file and no MD5'))
check('git source: never a file', sy.source_md5(dl('git+https://github.com/o/zeromq-4.3.5.tar.gz'), dl_dir)[0], None)
check('nothing is downloaded for a missing file', [r for r in Mock.requests], [])

# ---------------------------------------------------------------- B1: privacy (what is sent)
check('url github', sy.resolve_url_for('https://github.com/o/r/archive/v1.tar.gz'), 'https://github.com/o/r/archive/v1.tar.gz')
check('url git+https params dropped', sy.resolve_url_for('git+https://github.com/o/r.git@abc;protocol=https;branch=m'),
      'git+https://github.com/o/r.git@abc')
check('url query dropped', sy.resolve_url_for('https://gitlab.com/o/r/-/archive/v1/r.tar.gz?private_token=x'),
      'https://gitlab.com/o/r/-/archive/v1/r.tar.gz')
check('url host lowercased', sy.resolve_url_for('https://GitHub.com/o/r/a.tar.gz'), 'https://github.com/o/r/a.tar.gz')
check('url pypi', sy.resolve_url_for('https://files.pythonhosted.org/packages/source/s/six/six-1.16.0.tar.gz'),
      'https://files.pythonhosted.org/packages/source/s/six/six-1.16.0.tar.gz')
check('url crate', sy.resolve_url_for('crate://crates.io/asn1/0.15.5'), 'crate://crates.io/asn1/0.15.5')
check('url static.crates.io', sy.resolve_url_for('https://static.crates.io/crates/a/a-1.crate'),
      'https://static.crates.io/crates/a/a-1.crate')
check('url gnu', sy.resolve_url_for('https://ftp.gnu.org/gnu/bash/bash-3.2.57.tar.gz'),
      'https://ftp.gnu.org/gnu/bash/bash-3.2.57.tar.gz')
check('url www stripped for the allowlist', sy.resolve_url_for('https://www.x.org/releases/individual/lib/libICE-1.1.1.tar.xz'),
      'https://www.x.org/releases/individual/lib/libICE-1.1.1.tar.xz')
check('url git+git', sy.resolve_url_for('git+git://git.yoctoproject.org/opkg-utils@abc;protocol=https'),
      'git+git://git.yoctoproject.org/opkg-utils@abc')
check('url gitsm+https sent as git+https', sy.resolve_url_for('gitsm+https://github.com/o/r.git@abc;protocol=https;branch=m'),
      'git+https://github.com/o/r.git@abc')
check('url gitsm+https, any host', sy.resolve_url_for('gitsm+https://git.internal.example/o/r.git@abc'), 'git+https://git.internal.example/o/r.git@abc')
check('url any host', sy.resolve_url_for('https://curl.se/download/curl-8.7.1.tar.xz'), 'https://curl.se/download/curl-8.7.1.tar.xz')
check('url gitsm+ssh not sent', sy.resolve_url_for('gitsm+ssh://git@github.com/o/r.git@abc'), None)
for loc in ('git+ssh://git.internal.example/team/example-app.git@abc',
            'git+ssh://git@github.com/o/r.git@abc', 'https://user:pw@github.com/o/r/a.tar.gz',
            'https://tok@github.com/o/r/a.tar.gz', 'https://github.com:8443/o/r/a.tar.gz',
            'file:///home/u/src/a.tar.gz', 'NOASSERTION'):
    check(f'url not sent: {loc}', sy.resolve_url_for(loc), None)

recipes_t = {
    'SPDXRef-Recipe-zeromq': sy.YoctoPackage(spdx={'name': 'zeromq', 'versionInfo': '4.3.5'}, downloads=[dl(z_loc, sha_hex)]),
    'SPDXRef-Recipe-ply': sy.YoctoPackage(spdx={'name': 'python3-ply', 'versionInfo': '3.11'},
                                          downloads=[dl('https://www.dabeaz.com/ply/ply-3.11.tar.gz', 'aa', md5='12' * 16)]),
    'SPDXRef-Recipe-example-app': sy.YoctoPackage(spdx={'name': 'example-app', 'versionInfo': '1.2.0'},
                                                  downloads=[dl('git+ssh://git.internal.example/team/example-app.git@abc123')]),
    'SPDXRef-Recipe-intree': sy.YoctoPackage(spdx={'name': 'intree', 'versionInfo': '1'},
                                             downloads=[dl('https://internal.example/src/intree-1.tar.gz', 'bb')]),
    'SPDXRef-Recipe-zstd': sy.YoctoPackage(spdx={'name': 'zstd', 'versionInfo': '1.5.5'},
                                           downloads=[dl('git+https://github.com/facebook/zstd.git@63779c;protocol=https')]),
    'SPDXRef-Recipe-crypto': sy.YoctoPackage(spdx={'name': 'python3-cryptography', 'versionInfo': '42.0.5'}, downloads=[
        dl('https://files.pythonhosted.org/packages/source/c/cryptography/cryptography-42.0.5.tar.gz', 'cc'),
        dl('crate://crates.io/asn1/0.15.5', 'dd', name='crypto-source-5')]),
}
recipes_t['SPDXRef-Recipe-submod'] = sy.YoctoPackage(spdx={'name': 'submod', 'versionInfo': '2.0'}, downloads=[
    dl('gitsm+https://github.com/o/submod.git@77aa;protocol=https;branch=main')])
sources, meta = sy.resolve_requests(recipes_t, dl_dir)
by_name = {(s.get('name'), s.get('version')): s for s in sources}
check('sent: only allowed keys', all(set(s) <= {'id', 'md5', 'url', 'name', 'version'} for s in sources), True)
check('sent: opaque ids', [s['id'] for s in sources], [f's{i}' for i in range(1, len(sources) + 1)])
check('sent: zeromq md5 + allowed url', by_name[('zeromq', '4.3.5')],
      {'id': by_name[('zeromq', '4.3.5')]['id'], 'md5': md5_hex, 'url': z_loc, 'name': 'zeromq', 'version': '4.3.5'})
check('sent: spdx md5 and url, any host', sorted(by_name[('python3-ply', '3.11')]), ['id', 'md5', 'name', 'url', 'version'])
check('sent: git github without md5 -> url only', by_name[('zstd', '1.5.5')].get('url'), 'git+https://github.com/facebook/zstd.git@63779c')
check('sent: crate uses its own name/version', ('asn1', '0.15.5') in by_name, True)
check('not sent: proprietary git+ssh', any(s.get('name') == 'example-app' for s in sources), False)
check('sent: no md5, url on any host', by_name[('intree', '1')].get('url'), 'https://internal.example/src/intree-1.tar.gz')
check('nothing local leaks', any(tmp in json.dumps(s) or 'sha' in json.dumps(s) for s in sources), False)
check('meta maps back', meta[by_name[('zeromq', '4.3.5')]['id']], ('SPDXRef-Recipe-zeromq', 0, 'MD5 of zeromq-4.3.5.tar.gz'))
check('sent: gitsm github -> git+https url', by_name[('submod', '2.0')],
      {'id': by_name[('submod', '2.0')]['id'], 'url': 'git+https://github.com/o/submod.git@77aa', 'name': 'submod', 'version': '2.0'})
check('meta of a url-only source', meta[by_name[('zstd', '1.5.5')]['id']], ('SPDXRef-Recipe-zstd', 0, 'download URL'))

# --hashes-only: no URL leaves the machine; a source without MD5 is then not sent at all
sources_h, meta_h = sy.resolve_requests(recipes_t, dl_dir, send_urls=False)
check('hashes only: no url in any source', [s for s in sources_h if 'url' in s], [])
check('hashes only: only id, md5, name, version', {k for s in sources_h for k in s}, {'id', 'md5', 'name', 'version'})
check('hashes only: sources with an md5', sorted(s['name'] for s in sources_h), ['python3-ply', 'zeromq'])
check('hashes only: md5 unchanged', {s['name']: s['md5'] for s in sources_h}, {'zeromq': md5_hex, 'python3-ply': '12' * 16})
check('hashes only: no host name sent', any('github' in json.dumps(s) for s in sources_h), False)
check('hashes only: meta', sorted(meta_h.values()), [('SPDXRef-Recipe-ply', 0, 'MD5 recorded in the Yocto SPDX'),
                                                      ('SPDXRef-Recipe-zeromq', 0, 'MD5 of zeromq-4.3.5.tar.gz')])
check('default sends urls', sy.resolve_requests(recipes_t, dl_dir), (sources, meta))

# ---------------------------------------------------------------- B1: resolve client
zid = by_name[('zeromq', '4.3.5')]['id']
Mock.requests, Mock.status = [], 200


def cand(purl, version, by='md5', vm='exact', name=True, notes=()):
    c = {'purl': purl, 'version': version, 'matched_by': by, 'version_match': vm, 'name_match': name}
    if notes:
        c['notes'] = list(notes)
    return c


Mock.answers = {zid: [cand('pkg:sourceforge/zeromq.mirror/zeromq', '4.3.5'),
                      cand('pkg:github/zeromq/libzmq', '4.3.5', notes=['SOURCE_URL_MATCH'])]}
sy.RESOLVE_BATCH = 2
resolved = sy.resolve_sources(sources, sy.Api(BASE, 'KEY123'))
posts = [r for r in Mock.requests if r[0] == 'POST']
check('batches of 2', [len(r[3]['sources']) for r in posts], [min(2, len(sources) - i) for i in range(0, len(sources), 2)])
check('several batches', len(posts) >= 3, True)
check('endpoint path', {r[1] for r in posts}, {'/v3/components/resolve'})
check('api key header', {r[2].get('X-Api-Key') or r[2].get('x-api-key') for r in posts}, {'KEY123'})
check('json body', {r[2].get('Content-Type') for r in posts}, {'application/json'})
check('max_candidates', {r[3]['max_candidates'] for r in posts}, {20})
check('all sources answered', sorted(resolved), sorted(s['id'] for s in sources))
check('results by source id', resolved[zid]['candidates'], Mock.answers[zid])
check('user agent', {r[2].get('User-Agent') for r in posts}, {'scanoss-yocto'})

# pick_identity: only the safe cases, whatever the order
pi = sy.pick_identity
mirror, up_url = cand('pkg:github/fork/z', '1'), cand('pkg:github/up/z', '1', notes=['SOURCE_URL_MATCH'])
check('identity: hash + url beats a first-ranked fork', pi([mirror, up_url]), (up_url, 'file+url'))
rule = cand('pkg:gnu/gnu/bash', '5.2.21', 'url_rule', notes=['SOURCE_URL_MATCH'])
check('identity: url rule with version', pi([rule]), (rule, 'url'))
rule_a = cand('pkg:generic/sourceware.org/glibc', '2.39.0', 'url_rule', 'approximate', notes=['SOURCE_URL_MATCH'])
check('identity: url rule approximate (+git)', pi([rule_a]), (rule_a, 'url'))
commit = cand('pkg:github/thkukuk/libnsl', 'd4b22e5', 'commit', notes=['SOURCE_URL_MATCH'])
check('identity: commit', pi([commit]), (commit, 'url'))
rule_nov = cand('pkg:generic/sourceware.org/bzip2', '', 'url_rule', 'none', notes=['SOURCE_URL_MATCH', 'VERSION_NOT_FOUND'])
check('identity: url rule without version is not safe', pi([rule_nov]), (None, None))
parent = cand('pkg:sourceforge/lxde', '1.1.0', 'url_rule', notes=['SOURCE_URL_MATCH', 'PARENT_PROJECT'])
check('identity: parent project is not safe', pi([parent]), (None, None))
redis = cand('pkg:gnome/chrpath', '0.16.0')
check('identity: hash + name (origin not confirmed)', pi([rule_nov, redis]), (redis, 'file'))
check('identity: hash without name is not safe', pi([cand('pkg:github/x/agg', '1', name=False)]), (None, None))
mangled = cand('pkg:sourceforge/immortalwrt/openssh', '9.6.0', vm='none', notes=['VERSION_NOT_FOUND'])
check('identity: same file, KB version label differs', pi([mangled]), (mangled, 'file'))
deb = cand('pkg:deb/debian/x', '1', notes=['DISTRO_PACKAGE'])
up_nov = cand('pkg:github/up/x', '0.9', vm='none')
up_ex = cand('pkg:github/mirror/x', '1')
check('identity file: exact version first', pi([deb, up_nov, up_ex]), (up_ex, 'file'))
check('identity file: upstream before distro', pi([deb, up_nov]), (deb, 'file'))
byname = cand('pkg:github/kmod-project/kmod', '31.0.0', 'name', notes=['MATCHED_BY_NAME'])
check('identity: name match is not safe', pi([byname]), (None, None))

# git sources: the repository the URL names, even without the version (level git-repo)
imx = cand('pkg:github/nxp-imx/linux-imx', '', 'url_rule', 'none', notes=['SOURCE_URL_MATCH', 'VERSION_NOT_FOUND'])
check('git-repo: a git source, its repository without the version', pi([imx], git=True), (imx, 'git-repo'))
check('git-repo: not for a tarball', pi([imx], git=False), (None, None))
check('git-repo: a version match is still level url', pi([rule, imx], git=True), (rule, 'url'))
check('git-repo: PARENT_PROJECT is not safe', pi([cand('pkg:github/o/umbrella', '', 'url_rule', 'none',
                                                        notes=['SOURCE_URL_MATCH', 'VERSION_NOT_FOUND', 'PARENT_PROJECT'])], git=True), (None, None))
check('git-repo: another name is not safe', pi([cand('pkg:github/o/other', '', 'url_rule', 'none', name=False,
                                                     notes=['SOURCE_URL_MATCH', 'VERSION_NOT_FOUND'])], git=True), (None, None))
check('git-repo: without SOURCE_URL_MATCH is not safe', pi([cand('pkg:github/o/x', '', 'url_rule', 'none', notes=['VERSION_NOT_FOUND'])],
                                                           git=True), (None, None))
check('git-repo: a name match is not a URL match', pi([cand('pkg:github/o/x', '', 'name', 'none', notes=['SOURCE_URL_MATCH'])],
                                                     git=True), (None, None))
check('git commit', [sy.git_commit(x) for x in (
    'git+https://github.com/nxp-imx/linux-imx.git@0123456789abcdef0123456789abcdef01234567',
    'git://github.com/o/foo.git;protocol=https;branch=main;rev=abcdef1234567',
    'git://github.com/o/foo.git;protocol=https;branch=main', 'git+https://h/r.git@main',
    'https://h/foo-1.0.tar.gz@abcdef1234567', 'NOASSERTION', '')],
      ['0123456789abcdef0123456789abcdef01234567', 'abcdef1234567', None, None, None, None, None])
git_entry = sy.YoctoPackage(spdx={'name': 'linux-imx', 'versionInfo': '6.6.23+git'},
                            downloads=[dl('git+https://github.com/nxp-imx/linux-imx.git@0123456789abcdef0123456789abcdef01234567')])
check('git-repo PURL: the repository at the commit', sy.sbom_purl(git_entry, imx, 'git-repo'),
      'pkg:github/nxp-imx/linux-imx@0123456789abcdef0123456789abcdef01234567')
git_nocommit = replace(git_entry, downloads=[dl('git://github.com/nxp-imx/linux-imx.git;protocol=https;branch=main')])
check('git-repo PURL: no commit (Honister) -> the recipe version', sy.sbom_purl(git_nocommit, imx, 'git-repo'),
      'pkg:github/nxp-imx/linux-imx@6.6.23%2Bgit')
git_recipes = {'R-x': git_entry, 'R-ssh': sy.YoctoPackage(spdx={'name': 'own', 'versionInfo': '1'},
                                                          downloads=[dl('git+ssh://git.example.com/team/own.git@0123456789abcdef0123456789abcdef01234567')])}
g_sources, g_meta = sy.resolve_requests(git_recipes)
check('git: the URL is sent with its commit; ssh never', g_sources,
      [{'id': 's1', 'url': 'git+https://github.com/nxp-imx/linux-imx.git@0123456789abcdef0123456789abcdef01234567',
        'name': 'linux-imx', 'version': '6.6.23+git'}])
g_idents = sy.identify(git_recipes, {'s1': {'id': 's1', 'candidates': [imx]}}, g_meta)
check('git-repo: identify', (g_idents['R-x'].level, 'R-ssh' in g_idents), ('git-repo', False))
g_pkg = {'name': 'linux-imx', 'externalRefs': []}
sy.apply_identity(git_entry, g_pkg, g_idents['R-x'], 'T')
check('git-repo: SBOM PURL and note', (get_purl(g_pkg), g_pkg['annotations'][0]['comment'].split(' (source')[0]), (
    'pkg:github/nxp-imx/linux-imx@0123456789abcdef0123456789abcdef01234567',
    'Identified by SCANOSS as pkg:github/nxp-imx/linux-imx: its git download URL names this repository; SCANOSS does not '
    'know the recipe version or commit (the knowledge base keeps releases by tag), so the version written is the commit Yocto fetched'))
check('git-repo: no other host rule, nothing to accept', sy.identify(git_recipes, {'s1': {'id': 's1', 'candidates': []}}, g_meta)['R-x'].level, None)

# identify + apply_identity
idents = sy.identify(recipes_t, resolved, meta)
z = idents['SPDXRef-Recipe-zeromq']
check('identified zeromq', (z.identity['purl'], z.level), ('pkg:github/zeromq/libzmq', 'file+url'))
out_t = {sid: {'name': e.spdx['name'], 'externalRefs': []} for sid, e in recipes_t.items()}
for sid, e in recipes_t.items():
    sy.apply_identity(e, out_t[sid], idents.get(sid), 'T')
check('sbom purl: registered type, recipe version', get_purl(out_t['SPDXRef-Recipe-zeromq']), 'pkg:github/zeromq/libzmq@4.3.5')
note = out_t['SPDXRef-Recipe-zeromq']['annotations'][0]['comment']
check('annotation how', note.startswith('Identified by SCANOSS as pkg:github/zeromq/libzmq@4.3.5: the source file and its download URL'), True)
check('annotation source', '(source zeromq-4.3.5.tar.gz, MD5 of zeromq-4.3.5.tar.gz)' in note, True)
check('annotation other candidates', 'other candidates (2 in total): pkg:sourceforge/zeromq.mirror/zeromq@4.3.5' in note, True)
check('not answered: generic purl from yocto', get_purl(out_t['SPDXRef-Recipe-zstd']),
      'pkg:generic/zstd@1.5.5?vcs_url=git%2Bhttps://github.com/facebook/zstd.git@63779c')
check('not answered: annotated as not identified', [a['comment'][:30] for a in out_t['SPDXRef-Recipe-zstd']['annotations']],
      ['Not identified by SCANOSS from', 'Not identified by SCANOSS; the'])
check('proprietary git: generic purl, never sent', get_purl(out_t['SPDXRef-Recipe-example-app']),
      'pkg:generic/example-app@1.2.0?vcs_url=git%2Bssh://git.internal.example/team/example-app.git@abc123')
check('gitsm: generic purl with vcs_url, as git+https', get_purl(out_t['SPDXRef-Recipe-submod']),
      'pkg:generic/submod@2.0?vcs_url=git%2Bhttps://github.com/o/submod.git@77aa')
check('public location: gitsm+ is git', sy.public_location('gitsm+https://github.com/o/r.git;branch=m'),
      ('vcs_url', 'git+https://github.com/o/r.git'))
check('public location: git+', sy.public_location('git+https://github.com/o/r.git@abc;protocol=https'),
      ('vcs_url', 'git+https://github.com/o/r.git@abc'))
check('public location: archive', sy.public_location('https://h.example/a-1.tar.gz;name=a'), ('download_url', 'https://h.example/a-1.tar.gz'))
check('public location: file', sy.public_location('file:///home/u/a.tar.gz'), None)
check('public location: NOASSERTION', sy.public_location('NOASSERTION'), None)

# SCANOSS-only PURL types are not written to the SBOM
e_bash = sy.YoctoPackage(spdx={'name': 'bash', 'versionInfo': '5.2.21'}, downloads=[dl('https://ftp.gnu.org/gnu/bash/bash-5.2.21.tar.gz')])
check('sbom purl: origin with a SCANOSS-only type (gnu) -> its PURL', sy.sbom_purl(e_bash, {'purl': 'pkg:gnu/gnu/bash', 'version': '5.2.21'}),
      'pkg:gnu/gnu/bash@5.2.21')
check('sbom purl: cpan keeps case', sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'liburi-perl', 'versionInfo': '5.27'}, downloads=[]),
                                                  {'purl': 'pkg:cpan/OALDERS/URI', 'version': '5.27.0'}), 'pkg:cpan/OALDERS/URI@5.27')
check('sbom purl: cpan keeps case, version in the candidate purl',
      sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'liburi-perl', 'versionInfo': '5.27'}, downloads=[]), {'purl': 'pkg:cpan/OALDERS/URI@5.27.0'}),
      'pkg:cpan/OALDERS/URI@5.27')
check('sbom purl: other types lower case', sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'x', 'versionInfo': '1'}, downloads=[]),
                                                        {'purl': 'pkg:github/Owner/Repo', 'version': '1.0'}), 'pkg:github/owner/repo@1')
# the '+git' rule: a recipe version with '+' (2.39+git, 1.0+gitAUTOINC+abc) is not a release;
# the identified component's version is written when it has one
e_glibc = sy.YoctoPackage(spdx={'name': 'glibc', 'versionInfo': '2.39+git'}, downloads=[])
check('sbom purl: +git recipe version -> candidate version',
      sy.sbom_purl(e_glibc, {'purl': 'pkg:generic/sourceware.org/glibc', 'version': '2.39.0'}), 'pkg:generic/sourceware.org/glibc@2.39.0')
check('sbom purl: +git, candidate without version -> recipe version, encoded',
      sy.sbom_purl(e_glibc, {'purl': 'pkg:generic/sourceware.org/glibc'}), 'pkg:generic/sourceware.org/glibc@2.39%2Bgit')
check('sbom purl: +git, candidate with empty version -> recipe version, encoded',
      sy.sbom_purl(e_glibc, {'purl': 'pkg:generic/sourceware.org/glibc', 'version': ''}), 'pkg:generic/sourceware.org/glibc@2.39%2Bgit')
e_auto = sy.YoctoPackage(spdx={'name': 'libnsl2', 'versionInfo': '2.0.1+gitAUTOINC+d4b22e54b5'}, downloads=[
    dl('git+https://github.com/thkukuk/libnsl@d4b22e5;protocol=https')])
check('sbom purl: +gitAUTOINC -> candidate version', sy.sbom_purl(e_auto, {'purl': 'pkg:github/thkukuk/libnsl', 'version': 'd4b22e5'}),
      'pkg:github/thkukuk/libnsl@d4b22e5')
check('sbom purl: +git without origin -> generic, recipe version encoded', sy.sbom_purl(e_auto),
      'pkg:generic/libnsl2@2.0.1%2BgitAUTOINC%2Bd4b22e54b5?vcs_url=git%2Bhttps://github.com/thkukuk/libnsl@d4b22e5')
check('sbom purl: +git, origin with a SCANOSS-only type -> its PURL, the component version',
      sy.sbom_purl(e_glibc, {'purl': 'pkg:gnu/gnu/glibc', 'version': '2.39.0'}), 'pkg:gnu/gnu/glibc@2.39.0')
check('sbom purl: release version unaffected by the candidate version',
      sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'z', 'versionInfo': '4.3.5'},
                                   downloads=[]), {'purl': 'pkg:github/zeromq/libzmq', 'version': 'v4.3.5'}),
      'pkg:github/zeromq/libzmq@4.3.5')
check('sbom purl: credentials dropped', sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'a', 'versionInfo': '1'}, downloads=[
    dl('https://u:p@host.example/a-1.tar.gz')])), 'pkg:generic/a@1?download_url=https://host.example/a-1.tar.gz')
check('sbom purl: nothing to build from', sy.sbom_purl(sy.YoctoPackage(spdx={'name': 'pg', 'versionInfo': '1'}, downloads=[])), None)
e_gnu = sy.YoctoPackage(spdx={'name': 'bash'}, downloads=[dl('https://ftp.gnu.org/gnu/bash/bash-5.2.21.tar.gz')])
o_gnu = {'name': 'bash', 'externalRefs': []}
info_gnu = sy.Identification(identity=rule, level='url', cands=[rule], result={'candidates': [rule]},
                             how='download URL', download=e_gnu.downloads[0], others=[])
sy.apply_identity(e_gnu, o_gnu, info_gnu, 'T')
check('origin with a SCANOSS-only type is the SBOM purl', o_gnu['externalRefs'][-1]['referenceLocator'], 'pkg:gnu/gnu/bash')
check('no "built from the recipe" note for it', any('built from the' in a['comment'] for a in o_gnu['annotations']), False)
check('resolution note', sy.resolution_note(info_gnu), o_gnu['annotations'][0]['comment'])
check('resolution note text', sy.resolution_note(info_gnu),
      'Identified by SCANOSS as pkg:gnu/gnu/bash@5.2.21: its download URL names it and it has the recipe version '
      '(no file hash match) (source bash-5.2.21.tar.gz, download URL)')

# a crate source of a recipe is recorded, but never becomes the recipe's PURL
cid = by_name[('asn1', '0.15.5')]['id']
resolved2 = {cid: {'id': cid, 'candidates': [cand('pkg:cargo/asn1', '0.15.5', notes=['SOURCE_URL_MATCH'])]}}
idents2 = sy.identify(recipes_t, resolved2, meta)
check('secondary source not the identity', idents2['SPDXRef-Recipe-crypto'].identity, None)
o_c = {'name': 'c', 'externalRefs': []}
sy.apply_identity(recipes_t['SPDXRef-Recipe-crypto'], o_c, idents2['SPDXRef-Recipe-crypto'], 'T')
check('secondary source annotated', any('asn1-0.15.5.crate: pkg:cargo/asn1@0.15.5' in a['comment'] for a in o_c['annotations']), True)

# an API error stops the run (sys.exit with a message); there is no fallback
R_URL = BASE + '/v3/components/resolve'
for status in (401, 403):
    Mock.status, Mock.requests = status, []
    check(f'resolve {status}: exits, key message', exit_of(sy.resolve_sources, sources, sy.Api(BASE, 'K')),
          f'SCANOSS refused the request (HTTP {status} at {R_URL}): check SCANOSS_API_KEY and its access')
    check(f'resolve {status}: stops at the first request', len(Mock.requests), 1)
for status in (404, 500, 503):
    Mock.status, Mock.requests = status, []
    check(f'resolve {status}: exits', exit_of(sy.resolve_sources, sources, sy.Api(BASE, 'K')),
          f'SCANOSS answered HTTP {status} at {R_URL}; nothing was written, run again later')
    check(f'resolve {status}: stops at the first request', len(Mock.requests), 1)
Mock.status, Mock.requests = 200, []
check('resolve does not follow redirects (key not resent)',
      (exit_of(sy.resolve_sources, sources, sy.Api(BASE + '/redirect-ok', 'K')), [r[1] for r in Mock.requests]),
      (f'SCANOSS answered HTTP 302 at {BASE}/redirect-ok/v3/components/resolve; nothing was written, run again later',
       ['/redirect-ok/v3/components/resolve']))
check('no-redirect handler refuses every redirect', sy._NoRedirects().redirect_request(None, None, 302, 'Found', {}, BASE), None)
msg = exit_of(sy.resolve_sources, sources, sy.Api(CLOSED, 'K'))
check('resolve unreachable: exits', (msg or '').startswith(f'SCANOSS is not reachable at {CLOSED}/v3/components/resolve: '), True)
for body in (b'[]', b'"ok"', b'null'):
    Mock.raw_body, Mock.requests = body, []
    check(f'resolve body {body.decode()}: exits', exit_of(sy.resolve_sources, sources, sy.Api(BASE, 'K')), f'unexpected answer from {R_URL}')
    check(f'resolve body {body.decode()}: stops at the first request', len(Mock.requests), 1)
Mock.raw_body = b'<html>gateway</html>'
check('resolve body not JSON: exits', exit_of(sy.resolve_sources, sources, sy.Api(BASE, 'K')) is not None, True)
Mock.raw_body = b'{}'
check('resolve empty object: no results, no exit', sy.resolve_sources(sources, sy.Api(BASE, 'K')), {})
Mock.raw_body = None
check('Api.post returns the object', sorted(sy.Api(BASE, 'K').post(sy.RESOLVE_PATH, {'sources': [{'id': 's1', 'md5': 'ab'}]})), ['results', 'status'])
check('no sources: no request, no exit', (sy.resolve_sources([], sy.Api(CLOSED, 'K')), sy.identify(recipes_t, {}, {})), ({}, {}))
idents_none = sy.identify(recipes_t, {}, meta)
check('nothing resolved: no identity, no built-in rules', {v.identity for v in idents_none.values()}, {None})
check('nothing resolved: no level', {v.level for v in idents_none.values()}, {None})


# ---------------------------------------------------------------- B2: the scan confirms, never sets
def match(purl, *lics, version='1'):
    return [{'id': 'file', 'purl': [purl], 'version': version,
             'licenses': [{'name': n, 'source': s} for n, s in lics]}]


def scan_of(records):
    """read_scan of a scanoss-py results file with these {path: matches} records."""
    path = os.path.join(tmp, 'results.json')
    with open(path, 'w') as f_:
        json.dump(dict(records), f_)
    return sy.read_scan(path)


per = {
    'R-zlib': scan_of(
        [(f'zlib/f{i}.c', match('pkg:github/madler/zlib', ('Zlib', 'component_declared'))) for i in range(8)]
        + [('zlib/contrib/x.c', match('pkg:github/other/agpl-thing', ('AGPL-3.0', 'component_declared'),
                                      ('AGPL-3.0', 'file_header')))]
        + [('zlib/none.txt', [{'id': 'none'}])]),
    'R-example-app': scan_of(
        [(f'example-app/src/m{i}.py', match('pkg:github/someone/gpl-tool', ('GPL-2.0', 'component_declared'))) for i in range(3)]),
    'R-busybox': scan_of(
        [(f'busybox-1.36.1/b{i}.c', match('pkg:github/mirror/busybox', ('MIT', 'component_declared'))) for i in range(4)]),
    'R-avahi': scan_of([(f'avahi/a{i}.c', match(f'pkg:github/x/c{i}', ('LGPL-2.1', 'component_declared'))) for i in range(4)]),
}
check('scan files incl. unmatched', per['R-zlib'].files, 10)
check('scan dominant', per['R-zlib'].components.most_common(1), [('pkg:github/madler/zlib', 8)])
check('scan dominant()', sy.dominant(per['R-zlib']), ('pkg:github/madler/zlib', 8))
check('scan declared licenses per component', {c: dict(n) for c, n in per['R-zlib'].declared.items()},
      {'pkg:github/madler/zlib': {'Zlib': 8}, 'pkg:github/other/agpl-thing': {'AGPL-3.0': 1}})
check('scan evidence', dict(per['R-zlib'].evidence),
      {('Zlib', 'component_declared'): 8, ('AGPL-3.0', 'component_declared'): 1, ('AGPL-3.0', 'file_header'): 1})
check('scan: purl version and case folded', dict(scan_of([('a.c', match('pkg:github/Madler/Zlib@1.3'))]).components),
      {'pkg:github/madler/zlib': 1})
check('scan: first real match counts', dict(scan_of([('a.c', [{'id': 'none'}, *match('pkg:github/a/a'), *match('pkg:github/b/b')])]).components),
      {'pkg:github/a/a': 1})
with open(os.path.join(tmp, 'notresults.json'), 'w') as f:
    json.dump(['not', 'results'], f)
check('scan: not a results file -> exit', exit_of(sy.read_scan, os.path.join(tmp, 'notresults.json')),
      f'{os.path.join(tmp, "notresults.json")} is not a scanoss-py results file')


def recipe_pkg(declared, concluded='NOASSERTION'):
    return {'name': 'r', 'licenseDeclared': declared, 'licenseConcluded': concluded}


p = recipe_pkg('Zlib')
v = sy.apply_scan(p, per['R-zlib'], 'T')
check('confirmed: zlib', (v.status, p['licenseConcluded'], v.concluded), ('confirmed', 'Zlib', True))
check('confirmed annotation', p['annotations'][0]['comment'],
      'Confirmed by source scan: pkg:github/madler/zlib, 8 of 10 files')
check('scan license never concluded (no AGPL)', 'AGPL' in p['licenseConcluded'], False)

p = recipe_pkg('NONE')
v = sy.apply_scan(p, per['R-example-app'], 'T')
check('no declared license: never concluded', (v.status, p['licenseConcluded']), ('no_declared', 'NOASSERTION'))
check('no declared: differs not reported', bool(v.outside), False)
check('no declared: lists components', 'pkg:github/someone/gpl-tool (3 files)' in p['annotations'][0]['comment'], True)
p = recipe_pkg('NOASSERTION')
check('NOASSERTION declared: never concluded', (sy.apply_scan(p, per['R-example-app'], 'T').status, p['licenseConcluded']),
      ('no_declared', 'NOASSERTION'))

p = recipe_pkg('GPL-2.0-only AND LicenseRef-bzip2-1.0.4')
v = sy.apply_scan(p, per['R-busybox'], 'T')
check('not confirmed: busybox MIT', (v.status, bool(v.outside), p['licenseConcluded']),
      ('not_confirmed', True, 'NOASSERTION'))
note = p['annotations'][0]['comment']
check('not confirmed annotation', note,
      'Source scan: 4 files. Licenses declared by the dominant component pkg:github/mirror/busybox (4 of 4 files): MIT (4 files) '
      "(not within the recipe's declared license). Top components: pkg:github/mirror/busybox (4 files). "
      'Top license evidence: MIT [component_declared] (4 files)')
check('license note says nothing about the identification', ('confirmed' in note, 'identif' in note), (False, False))

p = recipe_pkg('LGPL-2.1-or-later')
v = sy.apply_scan(p, per['R-avahi'], 'T')
check('not confirmed: share below 50%', (v.status, bool(v.outside), p['licenseConcluded']),
      ('not_confirmed', False, 'NOASSERTION'))
check('license note: within the declared license, too few files', p['annotations'][0]['comment'].split('. Top')[0],
      'Source scan: 4 files. Licenses declared by the dominant component pkg:github/x/c0 (1 of 4 files): LGPL-2.1 '
      "(within the recipe's declared license, but it matches too few files to confirm it)")
p = recipe_pkg('MIT')
sy.apply_scan(p, sy.Scan(files=4, components=sy.Counter({'pkg:github/a/b': 4}), declared={}, evidence=sy.Counter()), 'T')
check('license note: dominant declares no license', p['annotations'][0]['comment'].split('. Top')[0],
      'Source scan: 4 files. The dominant component pkg:github/a/b (4 of 4 files) declares no license')
p = recipe_pkg('MIT')
sy.apply_scan(p, sy.Scan(files=3, components=sy.Counter(), declared={}, evidence=sy.Counter()), 'T')
check('license note: nothing matched', p['annotations'][0]['comment'],
      'Source scan: 3 files. No file matched a component. Top components: none. Top license evidence: none')

p = recipe_pkg('Zlib', concluded='Zlib AND MIT')
v = sy.apply_scan(p, per['R-zlib'], 'T')
check('API license takes precedence', (v.status, p['licenseConcluded'], v.concluded),
      ('confirmed', 'Zlib AND MIT', False))
check('API precedence annotated', 'license API kept' in p['annotations'][0]['comment'], True)

rec_nolic = sy.Scan(files=4, components=sy.Counter({'pkg:github/a/b': 4}), declared={}, evidence=sy.Counter())
rec_minor = sy.Scan(files=10, components=sy.Counter({'pkg:github/z/z': 9}),
                    declared={'pkg:github/z/z': sy.Counter({'MPL-2.0': 9, 'GPL-3.0-only': 1})}, evidence=sy.Counter())
v = sy.judge_scan(rec_minor, 'MPL-2.0')
check('one outside license blocks confirmation', (v.status, v.outside), ('not_confirmed', [('GPL-3.0-only', 1)]))
check('dominant declares nothing: not confirmed', sy.judge_scan(rec_nolic, 'MIT').status, 'not_confirmed')
check('family: GPL-2.0 vs -only / -or-later', sy.families('GPL-2.0-only OR GPL-2.0-or-later OR GPL-2.0+'), {'gpl-2.0'})
check('family skips exceptions', sy.families('GPL-2.0-only WITH Linux-syscall-note AND MIT'), {'gpl-2.0', 'mit'})
rec_gpl = sy.Scan(files=2, components=sy.Counter({'pkg:github/t/k': 2}),
                  declared={'pkg:github/t/k': sy.Counter({'GPL-2.0': 2})}, evidence=sy.Counter())
check('confirmed across family', sy.judge_scan(rec_gpl, 'GPL-2.0-only WITH Linux-syscall-note').status, 'confirmed')

# ---------------------------------------------------------------- B3: valid SPDX expressions
ex = {}
check('valid simple', sy.valid_expression('MIT'), True)
check('valid with', sy.valid_expression('GPL-2.0-only WITH Linux-syscall-note AND (MIT OR BSD-3-Clause)'), True)
check('valid plus', sy.valid_expression('GPL-2.0+'), True)
check('invalid exception alone', sy.valid_expression('GPL-2.0-only AND Linux-syscall-note'), False)
check('invalid with non-exception', sy.valid_expression('GPL-2.0-only WITH MIT'), False)
check('invalid unknown id', sy.valid_expression('MIT AND Foo'), False)
check('invalid parens', sy.valid_expression('(MIT AND BSD-3-Clause'), False)
check('invalid dangling op', sy.valid_expression('MIT AND'), False)
check('invalid NONE in expr', sy.valid_expression('MIT AND NONE'), False)
check('declared unknown yocto id', sy.declared_expression('MIT AND bzip2-1.0.4x', ex), 'MIT AND LicenseRef-bzip2-1.0.4x')
check('declared unknown defined', 'LicenseRef-bzip2-1.0.4x' in ex, True)
check('declared exception outside WITH',
      sy.declared_expression('GPL-3.0-or-later AND Autoconf-exception-3.0', ex),
      'GPL-3.0-or-later AND LicenseRef-Autoconf-exception-3.0')
check('declared exception after WITH kept', sy.declared_expression('GPL-2.0-only WITH Linux-syscall-note', ex),
      'GPL-2.0-only WITH Linux-syscall-note')
check('declared WITH non-exception', sy.declared_expression('GPL-2.0-only WITH Foo-exception', ex),
      'GPL-2.0-only AND LicenseRef-Foo-exception')
check('declared deprecated', sy.declared_expression('GPL-3.0-with-GCC-exception', ex), '(GPL-3.0-only WITH GCC-exception-3.1)')
check('declared docref', sy.declared_expression('DocumentRef-recipe-x:LicenseRef-PD AND MIT', ex), 'LicenseRef-PD AND MIT')
check('declared CLOSED', sy.declared_expression('CLOSED', ex), 'NONE')
check('declared empty', sy.declared_expression('', ex), 'NOASSERTION')
check('declared broken -> one ref', sy.declared_expression('MIT AND (BSD-3-Clause', ex), 'LicenseRef-MIT-AND-BSD-3-Clause')
check('declared broken defined', ex['LicenseRef-MIT-AND-BSD-3-Clause']['name'], 'MIT AND (BSD-3-Clause')
check('api expression valid', sy.normalize_id('MIT OR Apache-2.0', ex), '(MIT OR Apache-2.0)')
check('api expression with invalid token -> one ref', sy.normalize_id('MIT OR Foo Bar', ex), 'LicenseRef-scanoss-MIT-OR-Foo-Bar')
check('api exception alone -> ref', sy.normalize_id('Linux-syscall-note', ex), 'LicenseRef-scanoss-Linux-syscall-note')
check('api with-expression valid', sy.normalize_id('GPL-2.0-only WITH Linux-syscall-note', ex),
      '(GPL-2.0-only WITH Linux-syscall-note)')
check('api LicenseRef kept and defined', (sy.normalize_id('LicenseRef-C-Ares', ex), 'LicenseRef-C-Ares' in ex),
      ('LicenseRef-C-Ares', True))
check('api bad LicenseRef -> ref', sy.normalize_id('LicenseRef-a b', ex), 'LicenseRef-scanoss-LicenseRef-a-b')
for term in ('LicenseRef-scanoss-MIT-OR-Foo-Bar', 'LicenseRef-scanoss-Linux-syscall-note', 'LicenseRef-scanoss-LicenseRef-a-b'):
    check(f'ref defined {term}', term in ex and bool(ex[term]['extractedText']), True)
expr = lexpr(['MIT', 'Linux-syscall-note', 'LicenseRef-X1', 'Some Text'], '', ex)
check('every term valid', sy.valid_expression(expr), True)
check('every ref used is defined', set(sy.re.findall(r'LicenseRef-[A-Za-z0-9.-]+', expr)) <= set(ex), True)


# ---------------------------------------------------------------- licenses from /v3/licenses
def cand(purl, version, by='md5'):  # noqa: F811
    return {'purl': purl, 'version': version, 'matched_by': by, 'version_match': 'exact', 'name_match': True}


def lic_item(version, statement=None, ids=()):
    item = {'version': version, 'licenses': [{'id': i, 'full_name': i} for i in ids]}
    if statement is not None:
        item['statement'] = statement
    return item


c_first, c_second, c_third = cand('pkg:github/curl/curl', '8.7.1'), cand('pkg:deb/debian/curl', '8.7.1'), \
    cand('pkg:gnu/curl', '8.7.1', 'crc64')
c_url, c_url2 = cand('pkg:github/o/r', '1.0', 'url_rule'), cand('pkg:github/o/r2', '1.0', 'url_rule')
check('license candidates: all hash matches', sy.license_candidates([c_first, c_second, c_third, c_url], c_first),
      [c_first, c_second, c_third])
check('license candidates: identity first', sy.license_candidates([c_second, c_url, c_first, c_third], c_first),
      [c_first, c_second, c_third])
check('license candidates: url_rule only first', sy.license_candidates([c_url, c_url2], c_url), [c_url])
check('license candidates: url identity, hash candidates not used', sy.license_candidates([c_first, c_url, c_second], c_url), [c_url])
check('license ids: valid statement used', sy.license_ids(lic_item('1', 'MIT OR Apache-2.0', ['MIT', 'Apache-2.0'])),
      ['MIT OR Apache-2.0'])
check('license ids: invalid statement -> ids', sy.license_ids(lic_item('1', 'MIT or some text', ['MIT', 'Foo'])),
      ['MIT', 'Foo'])
check('license ids: AND statement -> ids', sy.license_ids(lic_item('1', 'GPL-2.0-only AND GPL-3.0-only', ['GPL-2.0-only', 'GPL-3.0-only'])),
      ['GPL-2.0-only', 'GPL-3.0-only'])
c_distro = dict(cand('pkg:deb/debian/python-curl', '8.7.1'), name_match=False)
check('license candidates: distribution prefix on the identity name is used',
      sy.license_candidates([c_first, c_distro], c_first), [c_first, c_distro])
c_bundle = dict(cand('pkg:github/facebook/rocksdb', 'third-party-deps'), name_match=False)
check('license candidates: a collection with another name is not used',
      sy.license_candidates([c_first, c_bundle, c_second], c_first), [c_first, c_second])
ex2 = {}
check('form: -only kept when the recipe declares or-later', sy.normalize_id('GPL-2.0-only', ex2), 'GPL-2.0-only')
check('form: + kept', sy.normalize_id('LGPL-2.1+', ex2), 'LGPL-2.1+')
check('form: -only not declared kept', sy.normalize_id('GPL-3.0-only', ex2), 'GPL-3.0-only')
check('form: bare not declared kept', sy.normalize_id('GPL-2.0', ex2), 'GPL-2.0')
check('AND statement inside declared OR: declared kept',
      sy.license_expression(sy.license_terms(['GPL-2.0-only', 'GPL-3.0-only'], ex2), 'GPL-2.0-only OR GPL-3.0-only'),
      'GPL-2.0-only OR GPL-3.0-only')
check('license ids: NO_INFO', sy.license_ids({'version': '1', 'info_code': 'NO_INFO'}), [])
check('license ids: no answer', sy.license_ids(None), [])

Mock.requests, Mock.lic_status = [], 200
LICENSES = {('pkg:deb/debian/curl', '8.7.1'): lic_item('8.7.1', 'curl', ['curl']),
            ('pkg:gnu/curl', '8.7.1'): lic_item('8.7.0', None, ['MIT'])}
Mock.licenses = LICENSES
lookups = [(c['purl'], c['version']) for c in (c_first, c_second, c_third, c_url)]
sy.LICENSES_BATCH = 3
answers = sy.fetch_licenses(lookups + lookups[:1], sy.Api(BASE, 'K'))
posts = [r for r in Mock.requests if r[0] == 'POST']
check('v3 licenses path', {r[1] for r in posts}, {'/v3/licenses'})
check('v3 licenses batches (deduplicated)', [len(r[3]['components']) for r in posts], [3, 1])
check('v3 licenses request shape', posts[0][3]['components'][0], {'purl': 'pkg:deb/debian/curl', 'requirement': '8.7.1'})
check('v3 licenses api key header', {r[2].get('X-Api-Key') or r[2].get('x-api-key') for r in posts}, {'K'})
check('v3 licenses matched by purl+requirement', answers[('pkg:deb/debian/curl', '8.7.1')]['statement'], 'curl')
check('v3 licenses NO_INFO kept', answers[('pkg:github/curl/curl', '8.7.1')].get('info_code'), 'NO_INFO')
check('v3 licenses: one answer per component', sorted(answers), sorted(set(lookups)))
L_URL = BASE + '/v3/licenses'
for status, want in ((401, f'SCANOSS refused the request (HTTP 401 at {L_URL}): check SCANOSS_API_KEY and its access'),
                     (403, f'SCANOSS refused the request (HTTP 403 at {L_URL}): check SCANOSS_API_KEY and its access'),
                     (404, f'SCANOSS answered HTTP 404 at {L_URL}; nothing was written, run again later'),
                     (500, f'SCANOSS answered HTTP 500 at {L_URL}; nothing was written, run again later')):
    Mock.lic_status, Mock.requests = status, []
    check(f'v3 licenses {status}: exits', (exit_of(sy.fetch_licenses, lookups, sy.Api(BASE, 'K')), len(Mock.requests)), (want, 1))
Mock.lic_status, Mock.requests = 200, []
check('v3 licenses unreachable: exits',
      (exit_of(sy.fetch_licenses, lookups, sy.Api(CLOSED, 'K')) or '').startswith(f'SCANOSS is not reachable at {CLOSED}/v3/licenses: '), True)
check('v3 licenses does not follow redirects',
      (exit_of(sy.fetch_licenses, lookups, sy.Api(BASE + '/redirect-ok', 'K')), [r[1] for r in Mock.requests]),
      (f'SCANOSS answered HTTP 302 at {BASE}/redirect-ok/v3/licenses; nothing was written, run again later', ['/redirect-ok/v3/licenses']))
Mock.raw_body, Mock.requests = b'[]', []
check('v3 licenses body []: exits', (exit_of(sy.fetch_licenses, lookups, sy.Api(BASE, 'K')), len(Mock.requests)),
      (f'unexpected answer from {L_URL}', 1))
Mock.raw_body = None
check('v3 licenses: nothing to ask, no request', sy.fetch_licenses([], sy.Api(CLOSED, 'K')), {})


def lic_case(cands, licenses, declared='NOASSERTION'):
    """apply_licenses for one recipe identified as cands[0], with these license answers in the mock."""
    Mock.licenses, Mock.requests = licenses, []
    out_ = {'R': {'name': 'r', 'licenseDeclared': declared, 'licenseConcluded': 'NOASSERTION',
                  'externalRefs': [sy.purl_ref(sy.candidate_purl(cands[0]))]}}
    idents_ = {'R': sy.Identification(identity=cands[0], level='file', cands=cands, download=dl('https://curl.se/download/curl-8.7.1.tar.xz'))}
    origin = sy.apply_licenses(out_, idents_, sy.Api(BASE, 'K'), {}, 'T')
    notes = [a['comment'] for a in out_['R'].get('annotations', [])]
    return origin.get('R'), out_['R']['licenseConcluded'], notes, get_purl(out_['R'])


o, lic, notes, purl = lic_case([c_first, c_second, c_third], LICENSES, 'curl')
check('fallback to second candidate', (o, lic), ('license API (other candidate)', 'curl'))
check('licenses asked for every candidate of the same file, in one request',
      [sorted((c['purl'], c['requirement']) for c in r[3]['components']) for r in Mock.requests],
      [sorted((c['purl'], c['version']) for c in (c_first, c_second, c_third))])
check('purl stays first-ranked', purl, 'pkg:github/curl/curl@8.7.1')
check('other-candidate annotation', ('pkg:deb/debian/curl@8.7.1' in notes[0], 'same source file (curl-8.7.1.tar.xz)'
                                     in notes[0], 'pkg:github/curl/curl@8.7.1' in notes[0]), (True, True, True))
check('other-candidate annotation text', notes,
      ["Licenses detected by SCANOSS for pkg:deb/debian/curl@8.7.1: curl; taken from candidate pkg:deb/debian/curl@8.7.1, "
       "which matched the same source file (curl-8.7.1.tar.xz) as the identified component pkg:github/curl/curl@8.7.1, "
       "which has no license data for the recipe's version"])
check('exact version: no nearest note', 'nearest' in notes[0], False)
ans_first = {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', 'MIT OR Apache-2.0', ['MIT', 'Apache-2.0'])}
o, lic, notes, _ = lic_case([c_first, c_second], ans_first)
check('first candidate statement used', (o, lic), ('license API (first candidate)', '(MIT OR Apache-2.0)'))
check('first candidate annotation', notes, ['Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: MIT OR Apache-2.0'])
o, lic, notes, _ = lic_case([c_first, c_second], {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', None, ['GPL-2.0'])},
                           'GPL-2.0-or-later')
check('SCANOSS id kept in licenseConcluded', lic, 'GPL-2.0')
check('SCANOSS id annotation: as returned', notes, ['Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: GPL-2.0'])
o, lic, notes, _ = lic_case([c_first, c_second], {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', 'Some Text', ['Foo Bar'])})
check('unknown id -> LicenseRef', lic, 'LicenseRef-scanoss-Foo-Bar')
o, lic, notes, _ = lic_case([c_first, c_second], {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', None, ['MIT', 'BSD-3-Clause'])})
check('several licenses: AND, sorted', (lic, notes), ('BSD-3-Clause AND MIT',
                                                      ['Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: BSD-3-Clause, MIT']))
o, lic, notes, _ = lic_case([c_first, c_second], {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', None, ['MIT', 'Apache-2.0'])},
                           'Apache-2.0 OR MIT')
check('all in the declared license: declared kept', (o, lic), ('license API (first candidate)', 'Apache-2.0 OR MIT'))
check('declared kept annotation', notes, ['Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: Apache-2.0, MIT; '
                                          'all of them are in the declared license, which is kept: Apache-2.0 OR MIT'])
o, lic, notes, _ = lic_case([c_first, c_second], {('pkg:github/curl/curl', '8.7.1'): lic_item('8.7.1', None, ['MIT', 'GPL-2.0-only'])},
                           'MIT')
check('beyond the declared license: AND, no "kept"', (lic, notes), (
    'GPL-2.0-only AND MIT', ['Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: GPL-2.0-only, MIT']))
o, lic, notes, _ = lic_case([c_first, c_second], {})
check('NO_INFO everywhere: nothing concluded', (o, lic, notes), (None, 'NOASSERTION', []))
o, lic, notes, _ = lic_case([c_third], LICENSES)
check('licenses of another version: not concluded, recorded', (o, lic, notes), (None, 'NOASSERTION', [
    'Licenses SCANOSS has for pkg:gnu/curl@8.7.1: MIT; not used as licenseConcluded: they are the licenses of version 8.7.0, '
    'not of 8.7.1']))

# rule: never take a license from a candidate that lacks the version
c_vnf = dict(cand('pkg:deb/dosfstools', '2.11.0+src'), version_match='none', notes=['VERSION_NOT_FOUND'])
c_vnf_exact = dict(cand('pkg:deb/other/dosfstools', '2.11'), notes=['VERSION_NOT_FOUND'])  # exact, but the note says otherwise
c_nofield = cand('pkg:deb/nofield/dosfstools', '2.11')
del c_nofield['version_match']
c_approx = dict(cand('pkg:deb/approx/dosfstools', '2.11.0'), version_match='approximate')
check('has_version', [sy.has_version(c) for c in (c_first, c_vnf, c_vnf_exact, c_nofield, c_approx)], [True, False, False, False, True])
check('license candidates: those without the version are left out',
      sy.license_candidates([c_first, c_vnf, c_vnf_exact, c_nofield, c_approx], c_first), [c_first, c_approx])
GPL3_OTHER = {('pkg:deb/dosfstools', '2.11.0+src'): lic_item('2.11.0+src', 'GPL-3.0-only', ['GPL-3.0-only'])}
o, lic, notes, _ = lic_case([c_first, c_vnf], GPL3_OTHER, 'GPL-2.0-only')
check('candidate with VERSION_NOT_FOUND: never asked, never concluded',
      (o, lic, notes, [c['purl'] for r in Mock.requests for c in r[3]['components']]),
      (None, 'NOASSERTION', [], ['pkg:github/curl/curl']))
o, lic, notes, _ = lic_case([c_vnf, c_first], {**GPL3_OTHER, **ans_first}, 'GPL-2.0-only')
check('identity without the version: recorded only, next candidate with the version used', (o, lic, notes), (
    'license API (other candidate)', '(MIT OR Apache-2.0)',
    ["Licenses SCANOSS has for pkg:deb/dosfstools@2.11.0+src: GPL-3.0-only; not used as licenseConcluded: SCANOSS does not "
     "know that component in the recipe's version; they are the licenses of version 2.11.0+src",
     'Licenses detected by SCANOSS for pkg:github/curl/curl@8.7.1: MIT OR Apache-2.0; taken from candidate '
     'pkg:github/curl/curl@8.7.1, which matched the same source file (curl-8.7.1.tar.xz) as the identified component '
     "pkg:deb/dosfstools@2.11.0+src, which has no license data for the recipe's version"]))
c_empty = cand('pkg:github/o/norel', '', 'url_rule')
o, lic, notes, _ = lic_case([c_empty], {('pkg:github/o/norel', ''): lic_item('0.9', None, ['GPL-3.0-only'])})
check('requirement empty: the answer is some version, recorded only', (o, lic, notes), (None, 'NOASSERTION', [
    "Licenses SCANOSS has for pkg:github/o/norel: GPL-3.0-only; not used as licenseConcluded: SCANOSS does not know that "
    "component in the recipe's version; they are the licenses of version 0.9"]))
o, lic, notes, _ = lic_case([c_empty], {('pkg:github/o/norel', ''): {'licenses': [{'id': 'MIT'}]}})
check('answer without a version: recorded only, says so', (lic, notes[0].endswith('SCANOSS does not say of which version')),
      ('NOASSERTION', True))
check('requirement empty: asked without a version', [r[3]['components'] for r in Mock.requests],
      [[{'purl': 'pkg:github/o/norel', 'requirement': ''}]])
o, lic, notes, _ = lic_case([c_approx], {('pkg:deb/approx/dosfstools', '2.11.0'): lic_item('2.11.0', None, ['GPL-2.0-only'])})
check('approximate version, same version answered: used', (o, lic), ('license API (first candidate)', 'GPL-2.0-only'))
o, lic, notes, _ = lic_case([c_url, cand('pkg:deb/debian/curl', '8.7.1', 'url_rule')], LICENSES)
check('url_rule: no fallback across candidates', (o, lic), (None, 'NOASSERTION'))
check('url_rule: only the identity is asked', [r[3]['components'] for r in Mock.requests], [[{'purl': 'pkg:github/o/r', 'requirement': '1.0'}]])
o, lic, notes, _ = lic_case([cand('pkg:deb/debian/curl', '8.7.1', 'url_rule')], LICENSES)
check('url_rule: first candidate used', (o, lic), ('license API (first candidate)', 'curl'))
Mock.requests = []
out_none = {'R': {'name': 'r', 'licenseDeclared': 'MIT', 'licenseConcluded': 'NOASSERTION'}}
check('not identified: no license asked, nothing concluded',
      (sy.apply_licenses(out_none, {'R': sy.Identification(identity=None, cands=[c_first])}, sy.Api(BASE, 'K'), {}, 'T'),
       out_none['R']['licenseConcluded'], Mock.requests), ({}, 'NOASSERTION', []))
check('part of: a recipe that builds one part of a project; distribution prefixes and versions are not parts',
      [sy.part_of(r, p_) for r, p_ in [('util-linux-libuuid', 'pkg:github/karelzak/util-linux'), ('glib-2.0', 'pkg:github/gnome/glib'),
                                      ('tzdata', 'pkg:github/eggert/tz'), ('python3-pycurl', 'pkg:pypi/pycurl'),
                                      ('curl', 'pkg:github/curl/curl'), ('gtk+3', 'pkg:github/gnome/gtk')]],
      ['util-linux', None, None, None, None, None])
saved_licenses = Mock.licenses
Mock.licenses = {('pkg:github/karelzak/util-linux', '2.39.3'): lic_item('2.39.3', None, ['GPL-2.0'])}
c_part = cand('pkg:github/karelzak/util-linux', '2.39.3', 'scan')
out_part = {'R': {'name': 'util-linux-libuuid', 'licenseDeclared': 'BSD-3-Clause', 'licenseConcluded': 'NOASSERTION'}}
check('part of a project: its licenses are an annotation, not licenseConcluded',
      (sy.apply_licenses(out_part, {'R': sy.Identification(identity=c_part, cands=[c_part])}, sy.Api(BASE, 'K'), {}, 'T'),
       out_part['R']['licenseConcluded'], [a['comment'] for a in out_part['R']['annotations']]),
      ({}, 'NOASSERTION', ['Licenses SCANOSS has for pkg:github/karelzak/util-linux@2.39.3: GPL-2.0; not used as licenseConcluded: '
                           "the recipe builds one part of util-linux; the licenses are the whole project's"]))
Mock.licenses = saved_licenses
Mock.lic_status = 500
check('apply_licenses: an API error stops the run',
      exit_of(sy.apply_licenses, {'R': {'name': 'r', 'licenseDeclared': 'MIT', 'licenseConcluded': 'NOASSERTION'}},
              {'R': sy.Identification(identity=c_first, cands=[c_first], download=dl('https://curl.se/curl-8.7.1.tar.xz'))}, sy.Api(BASE, 'K'), {}, 'T'),
      f'SCANOSS answered HTTP 500 at {L_URL}; nothing was written, run again later')
Mock.lic_status = 200

# ---------------------------------------------------------------- licenses detected in the root license files
def det(lic, detector='scancode', source='notice_declared'):
    return {'license_id': lic, 'detector': detector, 'confidence': 1, 'source': source,
            'evidence': {'start': 0, 'end': 10, 'evidence_url': 'https://x/v3/file-contents/1?start=0&end=10'}}


def ev_item(version, files):
    return {'version': version, 'files': [{'file': f_, 'file_id': 'id', 'detections': d_} for f_, d_ in files]}


zlib_ev = ev_item('1.3.1', [('LICENSE', [det('Zlib', 'licensecheck'), det('Zlib'), det('Zlib', 'licensecheck'), det('Zlib')]),
                            ('contrib/dotzlib/LICENSE_1_0.txt', [det('BSL-1.0')]), ('zlib.h', [det('Zlib', source='header_declared')]),
                            ('FAQ', [det('GPL-1.0-or-later')])])
check('root files: depth 0 only, detections deduplicated, detectors listed', sy.root_license_files(zlib_ev),
      [('LICENSE', 'license file', {'Zlib': ['licensecheck', 'scancode']})])
ffi_ev = ev_item('3.4.6', [('libffi-3.4.6/LICENSE', [det('MIT'), det('MIT', 'licensecheck')]),
                           ('libffi-3.4.6/LICENSE-BUILDTOOLS', [det('GPL-2.0-only'), det('GPL-2.0-or-later', 'licensecheck')]),
                           ('libffi-3.4.6/THIRD-PARTY-NOTICES', [det('Apache-2.0')]),
                           ('libffi-3.4.6/src/LICENSE', [det('GPL-3.0-only')])])
check('root files: depth 1 inside the release directory; tooling and third-party left out', sy.root_license_files(ffi_ev),
      [('libffi-3.4.6/LICENSE', 'license file', {'MIT': ['licensecheck', 'scancode']})])
several = ev_item('1', [('COPYING', [det('GPL-2.0-only')]), ('COPYING.LIB', [det('LGPL-2.1-or-later')]), ('NOTICE', [det('Apache-2.0')]),
                        ('Copyright.txt', [det('GPL-2.0-or-later WITH GCC-exception-2.0')]), ('licence.md', [det('MIT', 'licensecheck')]),
                        ('README', [det('MIT')])])
check('root files: several, each with its file; notices apart; expressions kept', sy.root_license_files(several), [
    ('COPYING', 'license file', {'GPL-2.0-only': ['scancode']}), ('COPYING.LIB', 'license file', {'LGPL-2.1-or-later': ['scancode']}),
    ('Copyright.txt', 'license file', {'GPL-2.0-or-later WITH GCC-exception-2.0': ['scancode']}),
    ('NOTICE', 'notice file', {'Apache-2.0': ['scancode']}), ('licence.md', 'license file', {'MIT': ['licensecheck']})])
check('root files: two directories at the top, none is the release directory',
      sy.root_license_files(ev_item('1', [('a-1/LICENSE', [det('MIT')]), ('b/LICENSE', [det('MIT')])])), [])
check('root files: only a tooling license file', sy.root_license_files(ev_item('1', [('LICENSE-BUILDTOOLS', [det('GPL-2.0-only')])])), [])
check('root files: NO_INFO, no answer, no detections',
      (sy.root_license_files({'info_code': 'NO_INFO'}), sy.root_license_files(None), sy.root_license_files(ev_item('1', [('LICENSE', [])]))),
      ([], [], []))
check('detected differs: by family', sy.detected_differs('GPL-2.0-or-later', [('COPYING', 'license file', {'GPL-2.0-only': ['x', 'y']})]), None)
check('detected differs: outside the declared license, with the file',
      sy.detected_differs('GPL-2.0-only', [('COPYING', 'license file', {'GPL-3.0-only': ['x', 'y'], 'GPL-2.0': ['x', 'y']}),
                                          ('LICENSE', 'license file', {'AGPL-3.0-only': ['x', 'y']})]),
      'GPL-3.0-only in COPYING; AGPL-3.0-only in LICENSE')
check('detected differs: notices are not compared', sy.detected_differs('MIT', [('NOTICE', 'notice file', {'GPL-3.0-only': ['x', 'y']})]), None)
check('detected differs: copyleft as strong as the declared one or stronger; permissive variants and weaker ones left out',
      [sy.detected_differs(d, [('COPYING', 'license file', {lic: ['x', 'y']})]) for d, lic in [
          ('ISC', 'MPL-2.0'), ('LGPL-2.1-or-later', 'GPL-2.0-only'), ('MIT', 'GPL-3.0-or-later'), ('MIT', 'X11'),
          ('BSD-3-Clause', 'BSD-2-Clause'), ('GPL-2.0-or-later', 'LGPL-2.0-or-later'), ('GPL-2.0-only', 'MIT'),
          ('BSD-3-Clause', 'Artistic-1.0'), ('GPL-2.0-only', 'GPL-3.0-only')]],
      ['MPL-2.0 in COPYING', 'GPL-2.0-only in COPYING', 'GPL-3.0-or-later in COPYING', None, None, None, None, None,
       'GPL-3.0-only in COPYING'])
check('detected differs: the declared license covers the same license in an earlier version, or a later one when or-later',
      [sy.detected_differs(d, [('COPYING', 'license file', {lic: ['x', 'y']})]) for d, lic in [
          ('LGPL-2.1-only', 'LGPL-2.0-or-later'), ('MPL-2.0', 'MPL-1.0'), ('GPL-1.0-or-later', 'GPL-2.0-only'),
          ('GPL-3.0-only', 'GPL-2.0-or-later'), ('LGPL-3.0-only', 'GPL-3.0-only'),
          ('LGPL-3.0-or-later OR GPL-2.0-or-later', 'GPL-3.0-only'), ('LGPL-2.1-only', 'GPL-3.0-only'),
          ('GPL-2.0', 'GPL-3.0-or-later')]],
      [None, None, None, None, None, None, 'GPL-3.0-only in COPYING', 'GPL-3.0-or-later in COPYING'])
check('detected differs: one detector alone is not enough; both on the family are',
      [sy.detected_differs('LGPL-2.1-only', [('COPYING', 'license file', lics)]) for lics in [
          {'GPL-2.0-only': ['scancode'], 'LGPL-2.1-or-later': ['licensecheck', 'scancode']},
          {'GPL-3.0-only': ['scancode'], 'GPL-3.0-or-later': ['licensecheck']}]],
      [None, 'GPL-3.0-only in COPYING; GPL-3.0-or-later in COPYING'])
check('detected differs: a deprecated id with its exception is its license; a minor version is the same license',
      [sy.detected_differs(d, [('COPYING', 'license file', {lic: ['x', 'y']})]) for d, lic in [
          ('GPL-3.0-with-autoconf-exception', 'GPL-3.0-or-later'), ('LGPL-2.0-only', 'LGPL-2.1-only')]],
      [None, None])
check('license version', [sy.license_version(x) for x in ('GPL-2.0-or-later', 'LGPL-2.1+', 'MPL-1.1', 'MIT', 'GPL-3.0-only')],
      [('gpl', (2, 0), True), ('lgpl', (2, 1), True), ('mpl', (1, 1), False), None, ('gpl', (3, 0), False)])
check('detected differs: nothing declared, nothing compared', sy.detected_differs('NOASSERTION', [('LICENSE', 'license file', {'MIT': ['x', 'y']})]),
      None)
check('detected differs: an expression, a copyleft part outside', sy.detected_differs('MIT', [('COPYING', 'license file',
                                                                                          {'MIT OR GPL-3.0-only': ['x', 'y']})]),
      'MIT OR GPL-3.0-only in COPYING')

Mock.requests, Mock.evidence, Mock.ev_status = [], {('pkg:github/madler/zlib', '1.3.1'): zlib_ev,
                                                    ('pkg:github/libffi/libffi', '3.4.6'): ffi_ev,
                                                    ('pkg:github/o/old', '2'): ev_item('1', [('LICENSE', [det('GPL-3.0-only')])]),
                                                    ('pkg:github/o/near', '2.3'): ev_item('2.1', [('COPYING', [det('BSD-3-Clause')])])}, 200
ev_idents = {'R-zlib': sy.Identification(identity=cand('pkg:github/madler/zlib', '1.3.1')),
             'R-ffi': sy.Identification(identity=cand('pkg:github/libffi/libffi', '3.4.6')),
             'R-old': sy.Identification(identity=cand('pkg:github/o/old', '2')),
             'R-near': sy.Identification(identity=cand('pkg:github/o/near', '2.3')),
             'R-nov': sy.Identification(identity=dict(cand('pkg:github/o/nov', '1'), version_match='none', notes=['VERSION_NOT_FOUND'])),
             'R-git': sy.Identification(identity=cand('pkg:github/o/git', '', 'url_rule')),
             'R-none': sy.Identification(identity=cand('pkg:github/o/none', '5')),
             'R-unid': sy.Identification(identity=None)}
ev_out = {sid: {'name': sid, 'licenseDeclared': 'MIT', 'licenseConcluded': 'NOASSERTION'} for sid in ev_idents}
sy.EVIDENCE_BATCH = 2
found = sy.apply_evidence(ev_out, ev_idents, sy.Api(BASE, 'K'), 'T')
posts = [r for r in Mock.requests if r[0] == 'POST']
check('evidence: path, batches, only identities with the version',
      ({r[1] for r in posts}, [len(r[3]['components']) for r in posts], sorted(c['purl'] for r in posts for c in r[3]['components'])),
      ({'/v3/license/evidence'}, [2, 2, 2], ['pkg:github/libffi/libffi', 'pkg:github/madler/zlib', 'pkg:github/o/near',
                                             'pkg:github/o/none', 'pkg:github/o/nov', 'pkg:github/o/old']))
check('evidence: request shape', (posts[0][3]['components'][0], posts[0][3]['search']),
      ({'purl': 'pkg:github/libffi/libffi', 'requirement': '3.4.6'},
       {'on_version_not_found': 'show_closest_lt', 'show_related_results': True}))
check('evidence: found for zlib, libffi and the closest version of the same major; another major and NO_INFO left out',
      sorted(found), ['R-ffi', 'R-near', 'R-zlib'])
check('evidence: the closest version is named', (found['R-near'][1], [a['comment'] for a in ev_out['R-near']['annotations']]),
      ('2.1', ['Detected by SCANOSS in the root license file COPYING of version 2.1 (SCANOSS has no evidence for 2.3; '
               'it is the closest version it has): BSD-3-Clause (scancode)']))
check('closest version: same major only, versions only',
      [sy.closest_version_usable(a, b) for a, b in [('4.14.2', '4.7.0'), ('3.2.57', '2.1.1'), ('8.7.1', '8.11.1'),
                                                    ('0.15.1', '3292b17'), ('d4b22e5', '2.0.1'), ('', '1.0'),
                                                    ('4.6.0+1', '4.7.1+1'), ('v2.3', '2.1-rc1')]],
      [True, False, True, False, False, False, True, True])
check('evidence: annotation', [a['comment'] for a in ev_out['R-zlib']['annotations']],
      ['Detected by SCANOSS in the root license file LICENSE: Zlib (licensecheck, scancode)'])
check('evidence: never declared or concluded', {(p_['licenseDeclared'], p_['licenseConcluded']) for p_ in ev_out.values()},
      {('MIT', 'NOASSERTION')})
check('evidence: nothing for the others', [sid for sid, p_ in ev_out.items() if p_.get('annotations')], ['R-zlib', 'R-ffi', 'R-near'])
Mock.ev_status = 500
(found, err) = stderr_of(sy.apply_evidence, ev_out, ev_idents, sy.Api(BASE, 'K'), 'T')
check('evidence: a failing service is a warning, not the end of the run', (found, err.splitlines()), ({}, [
    f'warning: SCANOSS answered HTTP 500 at {BASE}/v3/license/evidence',
    'warning: licenses detected in root license files are left out of the SBOM']))
Mock.ev_status, Mock.evidence = 200, {}
check('evidence: nothing identified, nothing asked', (sy.apply_evidence({}, {'R': sy.Identification(identity=None)}, sy.Api(CLOSED, 'K'), 'T')), {})

# ---------------------------------------------------------------- main(): the whole run against the mock
import re  # noqa: E402
import subprocess  # noqa: E402

API_KEY = 'SECRETKEY-e2e-123'
os.environ['SCANOSS_API_KEY'] = API_KEY  # scan_recipe hands the environment to scanoss-py
e2e = tempfile.mkdtemp()
spdx_dir, bin_dir = os.path.join(e2e, 'spdx'), os.path.join(e2e, 'bin')
os.makedirs(spdx_dir)
os.makedirs(bin_dir)
for i, d in enumerate(docs):
    with open(os.path.join(spdx_dir, f'{i}.spdx.json'), 'w') as f:
        json.dump(d, f)
tool_log = os.path.join(e2e, 'tool.log')
with open(os.path.join(bin_dir, 'scanoss-py'), 'w') as f:  # without --sources scanoss-py is never run
    f.write(f"""#!{sys.executable}
import json, sys
open({tool_log!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')
""")
os.chmod(os.path.join(bin_dir, 'scanoss-py'), 0o755)
env = {**os.environ, 'PATH': bin_dir + os.pathsep + os.environ.get('PATH', ''), 'SCANOSS_API_KEY': API_KEY}
env.pop('SCANOSS_API_URL', None)
out_file = os.path.join(e2e, 'out.json')


def run_main(base, *extra, run_env=None):
    """Run the script on the tiny SPDX. Returns (process, the SBOM or None if none was written)."""
    for path in (tool_log, out_file):
        if os.path.exists(path):
            os.remove(path)
    Mock.requests = []
    p = subprocess.run([sys.executable, '-I', SCRIPT, spdx_dir, '--api-url', base, '-o', out_file, *extra],
                       env=run_env or env, capture_output=True, text=True, cwd=e2e)
    sbom = json.load(open(out_file)) if os.path.exists(out_file) else None
    return p, sbom


def package(sbom, spdxid):
    return next(x for x in sbom['packages'] if x['SPDXID'] == spdxid)


def summary_rows(summary):
    """{label: value} of the rows of the summary table (label padded to 40 columns, value to 5)."""
    return {ln[:40].strip(): ln[40:].strip() for ln in summary.splitlines() if re.fullmatch(r' {4,6}\S.{33,35}[ \d]{5}', ln)}


def post_paths():
    return [r[1] for r in Mock.requests if r[0] == 'POST']


Mock.status, Mock.lic_status, Mock.raw_body = 200, 200, None
Mock.answers = {'s1': [cand('pkg:github/o/a', '1'), cand('pkg:deb/debian/a', '1')]}
Mock.licenses = {('pkg:deb/debian/a', '1'): lic_item('1', 'MIT', ['MIT'])}
p, sbom = run_main(BASE + '/')  # a trailing slash in the API URL is dropped
assert p.returncode == 0 and sbom, p.stderr
check('main: ok', (p.returncode, sbom is not None), (0, True))
recipe = package(sbom, 'SPDXRef-Recipe-a')
check('main: v3 licenses used; file level -> generic purl', (get_purl(recipe), recipe['licenseConcluded']),
      ('pkg:generic/a@1?download_url=https://github.com/o/a/releases/download/v1/a-1.tar.gz', 'MIT'))
check('main: scanoss-py not run without --sources', os.path.exists(tool_log), False)
check('main: resolve, licenses, then license evidence', post_paths(), ['/v3/components/resolve', '/v3/licenses', '/v3/license/evidence'])
check('main: v3 lookups are both hash candidates', [len(r[3]['components']) for r in Mock.requests if r[1] == '/v3/licenses'], [2])
check('main: api key sent in the header', {r[2].get('X-Api-Key') or r[2].get('x-api-key') for r in Mock.requests}, {API_KEY})
check('main: source sent with its url (no file, no md5)', Mock.requests[0][3]['sources'],
      [{'id': 's1', 'url': 'https://github.com/o/a/releases/download/v1/a-1.tar.gz', 'name': 'a', 'version': '1'}])
check('main: a package that declares another license than its recipe does not inherit', package(sbom, 'SPDXRef-Package-a')['licenseConcluded'],
      'NOASSERTION')
check('main: annotation of the license', [a['comment'] for a in recipe['annotations'] if a['comment'].startswith('Licenses')],
      ["Licenses detected by SCANOSS for pkg:deb/debian/a@1: MIT; taken from candidate pkg:deb/debian/a@1, which matched "
       "the same source file (a-1.tar.gz) as the identified component pkg:github/o/a@1, which has no license data for the recipe's version"])
# credentials of a download location never reach the SBOM
recipe_b = package(sbom, 'SPDXRef-Recipe-b')
check('main: credentials: downloadLocation', recipe_b['downloadLocation'], 'NOASSERTION')
check('main: credentials: purl without them', get_purl(recipe_b), 'pkg:generic/b?download_url=https://internal.example/src/b-1.tar.gz')
check('main: credentials: nowhere in the SBOM', [w for w in ('s3cr3t', 'builder', API_KEY) if w in open(out_file).read()], [])
check('main: credentials: location not sent', 'internal.example' in json.dumps([r[3] for r in Mock.requests]), False)
check('main: build-only recipe marked', recipe_b.get('comment'), 'Build-time dependency; not installed in the image')
# the summary is a table on stderr; stdout stays empty
check('main: nothing on stdout', p.stdout, '')
summary = p.stderr[p.stderr.index('Summary'):]
rows = summary_rows(summary)
check('main: summary rows', rows, {
    'Installed packages': '1', 'Recipes they come from': '1', 'Build-only recipes (not shipped)': '1',
    'Identified by SCANOSS': '1', 'file hash and recipe name': '1', 'No single component confirmed': '0', 'No source to look up': '0',
    'from SCANOSS license data': '1', 'not set (declared license only)': '0', 'with licenses detected': '0', 'of them from the closest version': '0'})
check('main: summary has no scan rows without --sources', 'Recipes scanned' in summary, False)
check('main: summary has no empty lists', ('No single component confirmed:' in summary, 'Scan failed' in summary), (False, False))
check('main: summary ends with the output file', summary.rstrip().splitlines()[-1], f'SBOM written to {out_file}')
check('main: progress before the summary', '1 recipes shipped in the image, 1 build-only' in p.stderr
      and 'Resolving 1 sources with SCANOSS' in p.stderr, True)

# licenses detected in the root license file: an annotation and a summary row
Mock.evidence = {('pkg:github/o/a', '1'): ev_item('1', [('a-1/COPYING', [det('GPL-3.0-only'), det('GPL-3.0-or-later', 'licensecheck')]),
                                                      ('a-1/src/a.c', [det('MIT')])])}
p, sbom = run_main(BASE)
check('main: evidence annotated', [a['comment'] for a in package(sbom, 'SPDXRef-Recipe-a')['annotations'] if a['comment'].startswith('Detected')],
      ['Detected by SCANOSS in the root license file a-1/COPYING: GPL-3.0-only (scancode), GPL-3.0-or-later (licensecheck)'])
check('main: evidence counted', summary_rows(p.stderr[p.stderr.index('Summary'):]).get('with licenses detected'), '1')
check('main: no declared license, no difference listed', 'Detected copyleft license' in p.stderr, False)
recipe_a_doc = json.loads(json.dumps(docs[2]))
recipe_a_doc['packages'][0]['licenseDeclared'] = 'GPL-2.0-only'
with open(os.path.join(spdx_dir, '2.spdx.json'), 'w') as f:
    json.dump(recipe_a_doc, f)
p, sbom = run_main(BASE)
check('main: detected license outside the declared one is listed',
      p.stderr[p.stderr.index('Detected copyleft license'):].splitlines()[:2],
      ['Detected copyleft license not in the declared one (root license files) (1):',
       '  a: declared GPL-2.0-only; detected GPL-3.0-only in a-1/COPYING; GPL-3.0-or-later in a-1/COPYING'])
def listed(title):
    return [line for line in p.stderr[p.stderr.index(title):].splitlines()[1:] if line.startswith('  ')][:1] if title in p.stderr else []
saved_licenses = Mock.licenses
check('main: a SCANOSS license of another family is a difference',
      (listed('SCANOSS license differs from the declared one (other licenses) ('), listed('SCANOSS license differs only in form')),
      (['  a: declared GPL-2.0-only; SCANOSS MIT'], []))
Mock.licenses = {('pkg:deb/debian/a', '1'): lic_item('1', 'GPL-2.0', ['GPL-2.0'])}
p, sbom = run_main(BASE)
check('main: only the form differs: listed apart',
      (listed('SCANOSS license differs from the declared one (other licenses) ('), listed('SCANOSS license differs only in form')),
      ([], ['  a: declared GPL-2.0-only; SCANOSS GPL-2.0']))
Mock.licenses = {('pkg:deb/debian/a', '1'): lic_item('1', 'GPL-3.0', ['GPL-3.0'])}
p, sbom = run_main(BASE)
check('main: a SCANOSS copyleft the declared license does not cover is listed first',
      (listed('SCANOSS license adds a copyleft'), listed('SCANOSS license differs from the declared one (other licenses) (')),
      (['  a: declared GPL-2.0-only; SCANOSS GPL-3.0'], []))
Mock.licenses = saved_licenses
with open(os.path.join(spdx_dir, '2.spdx.json'), 'w') as f:
    json.dump(docs[2], f)
Mock.evidence = {}

# nothing identified: listed by name
Mock.answers = {}
p, sbom = run_main(BASE)
check('main: not identified: still written', (p.returncode, get_purl(package(sbom, 'SPDXRef-Recipe-a'))),
      (0, 'pkg:generic/a@1?download_url=https://github.com/o/a/releases/download/v1/a-1.tar.gz'))
check('main: not identified: no license request', post_paths(), ['/v3/components/resolve'])
check('main: not identified: listed', p.stderr[p.stderr.index('Summary'):].splitlines()[-4:],
      ['No single component confirmed: not found by file hash or URL; scan the sources (--sources) to look further (1):',
       '  a', '', f'SBOM written to {out_file}'])
Mock.answers = {'s1': [cand('pkg:github/o/a', '1'), cand('pkg:deb/debian/a', '1')]}

# --hashes-only: the file's MD5 is sent, its URL is not
main_dl = os.path.join(e2e, 'dl')
os.makedirs(main_dl)
with open(os.path.join(main_dl, 'a-1.tar.gz'), 'wb') as f:
    f.write(payload)
p, sbom = run_main(BASE, '--downloads', main_dl)
check('main --downloads: md5 and url sent', Mock.requests[0][3]['sources'],
      [{'id': 's1', 'md5': md5_hex, 'url': 'https://github.com/o/a/releases/download/v1/a-1.tar.gz', 'name': 'a', 'version': '1'}])
p, sbom = run_main(BASE, '--downloads', main_dl, '--hashes-only')
check('main --hashes-only: ok', p.returncode, 0)
check('main --hashes-only: no url sent', Mock.requests[0][3]['sources'], [{'id': 's1', 'md5': md5_hex, 'name': 'a', 'version': '1'}])
check('main --hashes-only: no url in any resolve request',
      [s for r in Mock.requests if r[1] == '/v3/components/resolve' for s in r[3]['sources'] if 'url' in s or 'http' in json.dumps(s)], [])
check('main --hashes-only: still identified by the hash', package(sbom, 'SPDXRef-Recipe-a')['licenseConcluded'], 'MIT')
p, sbom = run_main(BASE, '--hashes-only')
check('main --hashes-only without a file: nothing sent at all', (p.returncode, Mock.requests, sbom is not None), (0, [], True))

# API errors: the run stops with a message and writes nothing
for status in (401, 403):
    Mock.status = status
    p, sbom = run_main(BASE)
    check(f'main: resolve {status} stops the run', (p.returncode, p.stderr.strip().splitlines()[-1]),
          (1, f'SCANOSS refused the request (HTTP {status} at {R_URL}): check SCANOSS_API_KEY and its access'))
    check(f'main: resolve {status}: nothing written, one request', (sbom, post_paths()), (None, ['/v3/components/resolve']))
Mock.status = 500
p, sbom = run_main(BASE)
check('main: resolve 500 stops the run', (p.returncode, p.stderr.strip().splitlines()[-1]),
      (1, f'SCANOSS answered HTTP 500 at {R_URL}; nothing was written, run again later'))
check('main: resolve 500: nothing written, no licenses call', (sbom, post_paths()), (None, ['/v3/components/resolve']))
Mock.status, Mock.raw_body = 200, b'[]'
p, sbom = run_main(BASE)
check('main: resolve body [] stops the run', (p.returncode, p.stderr.strip().splitlines()[-1], sbom),
      (1, f'unexpected answer from {R_URL}', None))
Mock.raw_body = None
p, sbom = run_main(CLOSED)
check('main: unreachable stops the run', (p.returncode, p.stderr.strip().splitlines()[-1].startswith(
    f'SCANOSS is not reachable at {CLOSED}/v3/components/resolve: '), sbom), (1, True, None))
check('main: unreachable: no request, no scanoss-py', (Mock.requests, os.path.exists(tool_log)), ([], False))
check('main: an error shows no summary', 'Summary' in p.stderr or 'SBOM written' in p.stderr, False)
for status, want in ((403, f'SCANOSS refused the request (HTTP 403 at {L_URL}): check SCANOSS_API_KEY and its access'),
                     (404, f'SCANOSS answered HTTP 404 at {L_URL}; nothing was written, run again later')):
    Mock.lic_status = status
    p, sbom = run_main(BASE)
    check(f'main: /v3/licenses {status} stops the run', (p.returncode, p.stderr.strip().splitlines()[-1]), (1, want))
    check(f'main: /v3/licenses {status}: nothing written, no scanoss-py fallback', (sbom, os.path.exists(tool_log), post_paths()),
          (None, False, ['/v3/components/resolve', '/v3/licenses']))
Mock.lic_status = 200
p, sbom = run_main(BASE + '/redirect-ok')
check('main: a redirect is an error, the key is not sent again', (p.returncode, sbom, post_paths()),
      (1, None, ['/redirect-ok/v3/components/resolve']))
p, sbom = run_main(BASE, run_env={k: v for k, v in env.items() if k != 'SCANOSS_API_KEY'})
check('main: no API key', (p.returncode, p.stderr.strip(), Mock.requests, sbom), (1, 'SCANOSS_API_KEY is not set', [], None))
p, sbom = run_main(CLOSED, run_env={**env, 'SCANOSS_API_URL': BASE})
check('main: --api-url wins over SCANOSS_API_URL', (f'SCANOSS is not reachable at {CLOSED}/v3/components/resolve: ' in p.stderr, Mock.requests),
      (True, []))
Mock.requests = []
p = subprocess.run([sys.executable, '-I', SCRIPT, spdx_dir, '-o', out_file], env={**env, 'SCANOSS_API_URL': BASE + '/'},
                   capture_output=True, text=True, cwd=e2e)
check('main: SCANOSS_API_URL used without --api-url', (p.returncode, post_paths()), (0, ['/v3/components/resolve', '/v3/licenses', '/v3/license/evidence']))
# options that are gone
for gone in (['-s', 'x.json'], ['--fetch-missing'], ['--resolve-url', BASE]):
    p, sbom = run_main(BASE, *gone)
    check(f'main: {gone[0]} is gone', (p.returncode, 'unrecognized arguments' in p.stderr, sbom, Mock.requests), (2, True, None, []))


# ---------------------------------------------------------------- per-recipe scan (--sources)
src_root = os.path.join(e2e, 'sources')
for d in ('a', 'b-2.0', 'c_1', 'c_2'):
    os.makedirs(os.path.join(src_root, d))
check('recipe dir: exact', sy.recipe_sources(src_root, 'a', '1'), os.path.join(src_root, 'a'))
check('recipe dir: name-version', sy.recipe_sources(src_root, 'b', '2.0'), os.path.join(src_root, 'b-2.0'))
check('recipe dir: single versioned', sy.recipe_sources(src_root, 'b', '9'), os.path.join(src_root, 'b-2.0'))
check('recipe dir: ambiguous', sy.recipe_sources(src_root, 'c', '3'), None)
check('recipe dir: absent', sy.recipe_sources(src_root, 'zz', '1'), None)
os.makedirs(os.path.join(src_root, 'recipe-yy'))
check('recipe dir: yocto archive name', sy.recipe_sources(src_root, 'yy', '1'), os.path.join(src_root, 'recipe-yy'))
for d in ('recipe-ww-3.1', 'recipe-vv_0.9', 'recipe-uu-1', 'recipe-uu-2', 'tt', 'recipe-tt', 'recipe-ss-extra'):
    os.makedirs(os.path.join(src_root, d))
check('recipe dir: recipe-<name>-<version>', sy.recipe_sources(src_root, 'ww', '3.1'), os.path.join(src_root, 'recipe-ww-3.1'))
check('recipe dir: recipe-<name>_<version>', sy.recipe_sources(src_root, 'vv', '0.9'), os.path.join(src_root, 'recipe-vv_0.9'))
check('recipe dir: recipe-<name>, single versioned', sy.recipe_sources(src_root, 'ww', '9'), os.path.join(src_root, 'recipe-ww-3.1'))
check('recipe dir: recipe-<name>, exact version among several', sy.recipe_sources(src_root, 'uu', '2'), os.path.join(src_root, 'recipe-uu-2'))
check('recipe dir: recipe-<name>, ambiguous', sy.recipe_sources(src_root, 'uu', '3'), None)
check('recipe dir: plain name before recipe-<name>', sy.recipe_sources(src_root, 'tt', '1'), os.path.join(src_root, 'tt'))
check('recipe dir: recipe-<other name> is not it', sy.recipe_sources(src_root, 'ss', '1'), None)
check('recipe dir: the prefix alone is not a recipe', sy.recipe_sources(src_root, 'recipe', '1'), None)
with open(os.path.join(src_root, 'recipe-qq'), 'w') as f:
    f.write('a file, not a directory')
check('recipe dir: a file named like it', sy.recipe_sources(src_root, 'qq', '1'), None)

scan_log = os.path.join(e2e, 'scan.log')
scan_bin = os.path.join(e2e, 'scanbin')
os.makedirs(scan_bin)
with open(os.path.join(scan_bin, 'scanoss-py'), 'w') as f:
    f.write(f"""#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
if args[0] != 'scan':
    sys.exit(2)
ident = {{'components': json.load(open(args[args.index('--settings') + 1]))['bom']['include']}} if '--settings' in args else None
if ident is None and '--skip-settings-file' not in args:
    sys.exit(3)
key = os.environ.get('SCANOSS_API_KEY')
root = args[2]
files = sorted(os.path.relpath(os.path.join(r, n), root).replace(os.sep, '/') for r, _, ns in os.walk(root) for n in ns)
open({scan_log!r}, 'a').write(json.dumps([os.path.basename(root), ident, key != {API_KEY!r} or key in ' '.join(args), files]) + '\\n')
if any(f.split('/')[-1] == 'FAIL' for f in files):
    json.dump({{'partial': []}}, open(args[args.index('-o') + 1], 'w'))
    sys.exit(1)
res = {{}}
for rel in files:  # like scanoss-py: one result per file, named by its path in the scanned directory
    if rel.endswith('.skip'):  # a file scanoss-py skips (binary, too small, by extension): no result
        continue
    words = open(os.path.join(root, rel), errors='replace').read().split()
    purl = words[0] if words and words[0].startswith('pkg:') else None
    res[rel] = [{{'id': 'file', 'purl': [purl], 'version': '1', 'licenses': []}}] if purl else [{{'id': 'none'}}]
json.dump(res, open(args[args.index('-o') + 1], 'w'))
""")
os.chmod(os.path.join(scan_bin, 'scanoss-py'), 0o755)


def set_matches(directory, purls):
    """Files m0.c, m1.c, ... in a directory, each matching one PURL in the mock scanoss-py."""
    for name_ in os.listdir(directory):
        if re.fullmatch(r'm\d+\.c', name_):
            os.remove(os.path.join(directory, name_))
    for i_, purl_ in enumerate(purls):
        with open(os.path.join(directory, f'm{i_}.c'), 'w') as f_:
            f_.write(f'{purl_} {i_}\n')


src_a = os.path.join(src_root, 'a')
set_matches(src_a, ['pkg:github/o/a'] * 3 + ['pkg:github/x/other'])
for d_ in ('b-2.0', 'tt'):  # every recipe directory has a file to scan
    with open(os.path.join(src_root, d_, d_[0] + '.c'), 'w') as f:
        f.write(f'int {d_[0]}0;\n')
scan_dir = os.path.join(e2e, 'scans')
os.makedirs(scan_dir)
cmd = [os.path.join(scan_bin, 'scanoss-py')]


def scan_calls():
    return [json.loads(ln) for ln in open(scan_log)] if os.path.exists(scan_log) else []


def clear_scan_log():
    if os.path.exists(scan_log):
        os.remove(scan_log)


path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', 'pkg:github/o/a')
check('scan: identify passed, key in the environment and not on the command line', scan_calls(),
      [['a', {'components': [{'purl': 'pkg:github/o/a'}]}, False, ['m0.c', 'm1.c', 'm2.c', 'm3.c']]])
check('scan: not reused first time', (path, reused), (os.path.join(scan_dir, 'a_1.json'), False))
check('scan: cache key written', sy.read_json(os.path.join(scan_dir, 'a_1.key.json')),
      {'identify': 'pkg:github/o/a', 'sources': sy.sources_digest(src_a)})
path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', 'pkg:github/o/a')
check('scan: reused with the same identify', (reused, len(scan_calls())), (True, 1))
path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: rescanned when identify changes', (reused, scan_calls()[-1][1], sy.read_json(os.path.join(scan_dir, 'a_1.key.json'))),
      (False, None, {'identify': None, 'sources': sy.sources_digest(src_a)}))
rec = sy.read_scan(path)
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '2', None)
check('scan: a new recipe version is scanned again', reused, False)
check('scan summary', (rec.files, rec.components.most_common(1)), (4, [('pkg:github/o/a', 3)]))

# the cache follows the source tree: an added file or a changed size scans again
n_calls = len(scan_calls())
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: unchanged sources reused', (reused, len(scan_calls()) - n_calls), (True, 0))
digest_before = sy.sources_digest(src_a)
os.makedirs(os.path.join(src_a, 'src'))
with open(os.path.join(src_a, 'src', 'new.c'), 'w') as f:
    f.write('int main(void) { return 0; }\n')
check('sources digest changes with an added file', sy.sources_digest(src_a) != digest_before, True)
path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: rescanned when a source file is added', (reused, len(scan_calls()) - n_calls), (False, 1))
check('scan: key follows the new tree', sy.read_json(os.path.join(scan_dir, 'a_1.key.json')),
      {'identify': None, 'sources': sy.sources_digest(src_a)})
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: reused again after that', (reused, len(scan_calls()) - n_calls), (True, 1))
with open(os.path.join(src_a, 'src', 'new.c'), 'a') as f:
    f.write('/* longer */\n')
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: rescanned when a file changes size', (reused, len(scan_calls()) - n_calls), (False, 2))
os.remove(os.path.join(src_a, 'src', 'new.c'))
path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: a removed file: the result is rebuilt from the per-file cache, nothing is scanned',
      (reused, len(scan_calls()) - n_calls, len(sy.read_json(path))), (False, 2, 4))
os.rmdir(os.path.join(src_a, 'src'))
check('sources digest: same tree, same digest', sy.sources_digest(src_a), digest_before)
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: an empty directory is not a change', (reused, len(scan_calls()) - n_calls), (True, 2))
os.remove(os.path.join(scan_dir, 'a_1.key.json'))
_, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: a result without its key is not reused, but its files are', (reused, len(scan_calls()) - n_calls), (False, 2))

# a file edited without changing its size is a change: its old result must not be reused
scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
with open(os.path.join(src_a, 'm0.c')) as f:
    m0_before = f.read()
with open(os.path.join(src_a, 'm0.c'), 'w') as f:
    f.write(m0_before.replace('pkg:github/o/a', 'pkg:github/o/z'))
path, reused = scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
check('scan: a same-size edit is scanned again', (reused, sy.read_json(path)['m0.c'][0]['purl']), (False, ['pkg:github/o/z']))
with open(os.path.join(src_a, 'm0.c'), 'w') as f:
    f.write(m0_before)
scan_recipe(cmd, src_a, scan_dir, 'a', '1', None)
# a scan that fails: no result, nothing kept, the next run tries again
src_f = os.path.join(src_root, 'tt')
with open(os.path.join(src_f, 'FAIL'), 'w') as f:
    f.write('x')
check('scan: scanoss-py fails -> no path, and a warning says why', stderr_of(scan_recipe, cmd, src_f, scan_dir, 'tt', '1', None),
      ((None, False), 'warning: tt: scanoss-py exited with code 1\n'))
check('scan: a failed scan leaves no result and no key',
      [n for n in os.listdir(scan_dir) if n in ('tt_1.json', 'tt_1.key.json')], [])
os.remove(os.path.join(src_f, 'FAIL'))
n_calls = len(scan_calls())
path, reused = scan_recipe(cmd, src_f, scan_dir, 'tt', '1', None)
check('scan: retried after a failure', (path, reused, len(scan_calls()) - n_calls), (os.path.join(scan_dir, 'tt_1.json'), False, 1))
with open(os.path.join(src_f, 'FAIL'), 'w') as f:
    f.write('x')
check('scan: a failed rescan does not hand back the old result', stderr_of(scan_recipe, cmd, src_f, scan_dir, 'tt', '1', None)[0], (None, False))
os.remove(os.path.join(src_f, 'FAIL'))
check('scan: scanoss-py missing -> exit', exit_of(scan_recipe, [os.path.join(e2e, 'no-such-scanoss-py')], src_f,
                                                  os.path.join(e2e, 'scans-empty'), 'tt', '3'),
      f'{os.path.join(e2e, "no-such-scanoss-py")} is not installed or not in PATH (see --scanoss-py)')

# the per-file cache: only files without a result for that context are scanned
pf_root, pf_scans = os.path.join(e2e, 'pf-src'), os.path.join(e2e, 'pf-scans')


def tree(name, files):
    """A recipe directory with these {relative path: content} files."""
    d_ = os.path.join(pf_root, name)
    shutil_rmtree(d_, ignore_errors=True)
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(d_, rel)), exist_ok=True)
        with open(os.path.join(d_, rel), 'w') as f_:
            f_.write(text)
    return d_


pf_files = {'p-1/src/one.c': 'pkg:github/o/p 1', 'p-1/src/two.c': 'pkg:github/o/p 2', 'p-1/README': 'readme',
            'p-1/logo.skip': 'binary', 'p-1/doc/copy.c': 'pkg:github/o/p 1'}
pf = tree('p', pf_files)
n_calls = len(scan_calls())
path, _ = scan_recipe(cmd, pf, pf_scans, 'p', '1')
full = sy.read_json(path)
check('file cache: first scan sends everything, at once', [c[3] for c in scan_calls()[n_calls:]], [sorted(pf_files)])
check('file cache: result keyed by the path in the recipe, skipped files absent',
      sorted(full), ['p-1/README', 'p-1/doc/copy.c', 'p-1/src/one.c', 'p-1/src/two.c'])
cache = sy.read_file_cache(sy.file_cache_path(pf_scans, None))
check('file cache: results by MD5 (one per content), skipped files by MD5 and path',
      (len(cache.scanned), sorted(x.split(' ', 1)[1] for x in cache.skipped)), (3, ['p-1/logo.skip']))
check('file cache: stored compressed, per context', sorted(os.listdir(os.path.join(pf_scans, 'file-cache'))), ['no-context.json.gz'])
pf = tree('p', {**pf_files, 'p-1/src/two.c': 'pkg:github/o/q 2', 'p-1/src/new.c': 'pkg:github/o/p 9'})
n_calls = len(scan_calls())
path, reused = scan_recipe(cmd, pf, pf_scans, 'p', '1')
partial = sy.read_json(path)
check('file cache: a changed and an added file are the only ones sent; the skipped file is not sent again',
      (reused, [c[:1] + c[3:] for c in scan_calls()[n_calls:]]), (False, [['files', ['p-1/src/new.c', 'p-1/src/two.c']]]))
fresh = os.path.join(e2e, 'pf-scans-fresh')
path_full, _ = scan_recipe(cmd, pf, fresh, 'p', '1')
check('file cache: merged result equals a full scan', partial, sy.read_json(path_full))
check('file cache: same JSON shape as scanoss-py (path -> matches)', partial['p-1/src/two.c'],
      [{'id': 'file', 'purl': ['pkg:github/o/q'], 'version': '1', 'licenses': []}])
pg = tree('g', {'g-2/elsewhere/same.c': 'pkg:github/o/p 1', 'g-2/same-skip.c': 'binary'})
n_calls = len(scan_calls())
path, _ = scan_recipe(cmd, pg, pf_scans, 'g', '2')
check('file cache: same content in another recipe and path is reused; skipped content at a new path is sent',
      ([c[3] for c in scan_calls()[n_calls:]], sorted(sy.read_json(path))), ([['g-2/same-skip.c']], ['g-2/elsewhere/same.c', 'g-2/same-skip.c']))
n_calls = len(scan_calls())
path, _ = scan_recipe(cmd, pf, pf_scans, 'p', '1', 'pkg:github/o/p')
check('file cache: another context scans every file again', ([c[1:2] + c[3:] for c in scan_calls()[n_calls:]], sorted(sy.read_json(path))),
      ([[{'components': [{'purl': 'pkg:github/o/p'}]}, sorted(f for f in sy.hash_files(pf))]], sorted(partial)))
check('file cache: one file per context', sorted(os.listdir(os.path.join(pf_scans, 'file-cache'))), ['no-context.json.gz', 'pkg_github_o_p.json.gz'])
pf = tree('p', {**pf_files, 'p-1/src/two.c': 'pkg:github/o/q 2', 'p-1/src/new.c': 'pkg:github/o/p 9', 'p-1/FAIL': 'x'})
cache_before = sy.read_file_cache(sy.file_cache_path(pf_scans, None))
check('file cache: a failed partial scan fails the recipe', stderr_of(scan_recipe, cmd, pf, pf_scans, 'p', '1')[0], (None, False))
check('file cache: ... and leaves the cache as it was', sy.read_file_cache(sy.file_cache_path(pf_scans, None)), cache_before)
with open(sy.file_cache_path(pf_scans, None), 'wb') as f:
    f.write(b'not gzip')
check('file cache: unreadable -> empty, everything is scanned again', sy.read_file_cache(sy.file_cache_path(pf_scans, None)),
      sy.FileCache())
check('hash files: relative paths with /, regular files only', sorted(sy.hash_files(tree('h', {'x/y.c': 'a', 'z': 'b'}))), ['x/y.c', 'z'])

# the second scanner, scanoss-cli: its results are read in scanoss-py's shape
cli_out = {'components': [
    {'purl': 'pkg:github/mirror/p', 'version': 'v1', 'licenses': [{'id': 'MIT', 'acknowledgement': 'declared'}],
     'evidence': [{'path': 'p-1/a.c', 'match_type': 'file', 'match_index': 0}, {'path': 'p-1/b.c', 'match_type': 'snippet', 'match_index': 1}]},
    {'purl': 'pkg:github/o/p', 'version': '1.0', 'evidence': [{'path': 'p-1/a.c', 'match_type': 'file', 'match_index': 1},
                                                             {'path': 'p-1/b.c', 'match_type': 'file', 'match_index': 0}]},
    {'purl': 'pkg:github/no/evidence'}, 'not a component']}
check('cli results: best match per file (lowest match_index), unmatched files, skipped files absent',
      sy.cli_results(cli_out, ['p-1/a.c', 'p-1/b.c', 'p-1/c.c']), {
          'p-1/a.c': [{'id': 'file', 'purl': ['pkg:github/mirror/p'], 'version': 'v1', 'licenses': [{'name': 'MIT', 'source': 'component_declared'}]}],
          'p-1/b.c': [{'id': 'file', 'purl': ['pkg:github/o/p'], 'version': '1.0', 'licenses': []}],
          'p-1/c.c': [{'id': 'none'}]})
check('cli results: empty answer', sy.cli_results({}, ['x']), {'x': [{'id': 'none'}]})
with open(os.path.join(e2e, 'x.wfp'), 'w') as f:
    f.write('file=abc,10,p-1/a,b.c\n4=1234\nfile=def,5,p-1/c.c\nfile=broken\n')
check('wfp paths (a comma in a path is kept)', (sy.wfp_paths(os.path.join(e2e, 'x.wfp')), sy.wfp_paths(os.path.join(e2e, 'none.wfp'))),
      (['p-1/a,b.c', 'p-1/c.c'], []))
with open(os.path.join(scan_bin, 'scanoss-cli'), 'w') as f:
    f.write(f"""#!{sys.executable}
import hashlib, json, os, sys
args = sys.argv[1:]
root, out, wfp = args[1], args[args.index('-o') + 1], args[args.index('--save-wfp') + 1]
ident = json.load(open(args[args.index('--identify') + 1])) if '--identify' in args else None
key = os.environ.get('SCANOSS_API_KEY')
files = sorted(os.path.relpath(os.path.join(r, n), root).replace(os.sep, '/') for r, _, ns in os.walk(root) for n in ns)
open({scan_log!r}, 'a').write(json.dumps(['cli', ident, key != {API_KEY!r} or key in ' '.join(args), files]) + '\\n')
if 'FAIL' in [f.split('/')[-1] for f in files]:
    sys.exit(1)
comps = {{}}
with open(wfp, 'w') as w:
    for rel in files:
        if rel.endswith('.skip'):
            continue
        data = open(os.path.join(root, rel), 'rb').read()
        w.write(f'file={{hashlib.md5(data).hexdigest()}},{{len(data)}},{{rel}}\\n')
        words = data.decode(errors='replace').split()
        if words and words[0].startswith('pkg:'):
            comps.setdefault(words[0], []).append({{'path': rel, 'match_type': 'file', 'match_index': 0}})
json.dump({{'components': [{{'purl': p, 'version': '1', 'evidence': e}} for p, e in comps.items()]}}, open(out, 'w'))
""")
os.chmod(os.path.join(scan_bin, 'scanoss-cli'), 0o755)
cli_cmd = [os.path.join(scan_bin, 'scanoss-cli')]
pc = tree('pc', pf_files)
n_calls = len(scan_calls())
path, reused = scan_recipe(cli_cmd, pc, pf_scans, 'pc', '1', 'pkg:github/o/p', scanner='scanoss-cli')
check('scanoss-cli: identity as --identify, key not on the command line', [c[:3] for c in scan_calls()[n_calls:]],
      [['cli', {'components': [{'purl': 'pkg:github/o/p'}]}, False]])
check('scanoss-cli: results read like scanoss-py', (dict(sy.read_scan(path).components), sy.read_scan(path).files),
      ({'pkg:github/o/p': 3}, 4))
check('scanoss-cli: its own per-file cache and key',
      ('scanoss-cli-pkg_github_o_p.json.gz' in os.listdir(os.path.join(pf_scans, 'file-cache')),
       sy.read_json(os.path.join(pf_scans, 'pc_1.key.json'))['scanner']), (True, 'scanoss-cli'))
check('scanoss-cli: reused on the next run', scan_recipe(cli_cmd, pc, pf_scans, 'pc', '1', 'pkg:github/o/p', scanner='scanoss-cli')[1], True)
check('scanoss-py after scanoss-cli: not taken from the other scanner', scan_recipe(cmd, pc, pf_scans, 'pc', '1', 'pkg:github/o/p')[1], False)

# scan_recipes: every recipe with a directory; failures and missing directories are named
recipes_s = {'R-a': sy.YoctoPackage(spdx={'name': 'a', 'versionInfo': '1'}), 'R-tt': sy.YoctoPackage(spdx={'name': 'tt', 'versionInfo': '1'}),
             'R-ww': sy.YoctoPackage(spdx={'name': 'ww', 'versionInfo': '3.1'}), 'R-nodir': sy.YoctoPackage(spdx={'name': 'nodir', 'versionInfo': '1'}),
             'R-c': sy.YoctoPackage(spdx={'name': 'c', 'versionInfo': '3'})}
with open(os.path.join(src_root, 'recipe-ww-3.1', 'FAIL'), 'w') as f:
    f.write('x')
scan_dir2 = os.path.join(e2e, 'scans2', 'nested')
n_calls = len(scan_calls())
(scans_s, failed_s, no_dir_s), err = stderr_of(
    sy.scan_recipes, sy.Scanner(cmd, scan_dir2), recipes_s, {'R-a': sy.Identification(identity=cand('pkg:github/o/a', '1')),
                                                              'R-tt': sy.Identification(identity=None)}, src_root)
check('scan_recipes: scanned', {sid: r.files for sid, r in scans_s.items()}, {'R-a': 4, 'R-tt': 1})
check('scan_recipes: failed names', failed_s, ['ww'])
check('scan_recipes: names with no directory', no_dir_s, ['c', 'nodir'])
check('scan_recipes: identity passed as --identify, by recipe name order', [c[:2] for c in scan_calls()[n_calls:]],
      [['a', {'components': [{'purl': 'pkg:github/o/a'}]}], ['tt', None], ['recipe-ww-3.1', None]])
check('scan_recipes: progress', ('Scanning the sources of 3 recipes' in err, 'scan failed, skipped' in err,
                                 '(2 scanned, 0 reused, 1 failed)' in err), (True, True, True))
(scans_s, failed_s, no_dir_s), err = stderr_of(
    sy.scan_recipes, sy.Scanner(cmd, scan_dir2), recipes_s, {'R-a': sy.Identification(identity=cand('pkg:github/o/a', '1'))}, src_root)
check('scan_recipes: second run reuses, retries the failed one', (sorted(scans_s), failed_s, '(0 scanned, 2 reused, 1 failed)' in err),
      (['R-a', 'R-tt'], ['ww'], True))
os.remove(os.path.join(src_root, 'recipe-ww-3.1', 'FAIL'))

# confirmation of a doubtful candidate, and the check of an identification
doubt = sy.Identification(identity=None, level=None, cands=[cand('pkg:github/fork/a', '1'), cand('pkg:github/o/a', '1', 'name')])
got = sy.confirm_by_scan(doubt, rec, 'a', '1')
check('scan confirms a candidate', (got and got['purl'], doubt.level, doubt.scan_share), ('pkg:github/o/a', 'scan', (3, 4)))
check('scan-confirmed resolution note', sy.resolution_note(replace(doubt, result=None, how='download URL', download=dl('https://h/a-1.tar.gz')))
      .endswith('; confirmed by the source scan: 3 of 4 files'), True)
nodoubt = sy.Identification(identity=None, level=None, cands=[cand('pkg:github/fork/a', '1')])
check('scan does not confirm a candidate it does not match', (sy.confirm_by_scan(nodoubt, rec, 'a', '1'), nodoubt.level), (None, None))
weak = scan_of([(f'w{i}.c', match(m_)) for i, m_ in enumerate(['pkg:github/o/a'] + ['pkg:github/x/other'] * 2)])
check('scan below half does not confirm', sy.confirm_by_scan(sy.Identification(identity=None, cands=[cand('pkg:github/o/a', '1')]), weak, 'a', '1'), None)
pk = {'name': 'a'}
check('identity supported: not flagged', sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/o/a', '1'), level='file'), rec, 'T'), False)
check('identity not supported, but too few files to say: not flagged',
      sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/o/a', '1'), level='file'), weak, 'T'), False)
plural = scan_of([(f'p{i}.c', match(m_)) for i, m_ in enumerate(['pkg:github/o/a'] * 5 + ['pkg:github/x/other'] * 3 + ['pkg:github/y/z'] * 3)])
check('identity below half but with more files than any other component: not flagged',
      sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/o/a', '1'), level='file'), plural, 'T'), False)
copy = scan_of([(f'c{i}.c', match(m_)) for i, m_ in enumerate(['pkg:gitlab/o/a'] * 4 + ['pkg:github/mirror/a'] * 8)])
check('the same project under another owner or host is not a doubt',
      sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:gitlab/o/a', '1'), level='file'), copy, 'T'), False)
copies = scan_of([(f'k{i}.c', match(m_)) for i, m_ in enumerate(['pkg:gitlab/o/a'] * 3 + ['pkg:github/m/a'] * 6 + ['pkg:github/f/a-fork'] * 5)])
check('copies under the same name count for the project (9 of 14), whatever a renamed fork has',
      sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:gitlab/o/a', '1'), level='file'), copies, 'T'), False)
weak = scan_of([(f'w{i}.c', match(m_)) for i, m_ in enumerate(['pkg:github/o/a'] * 4 + ['pkg:github/x/other'] * 8)])
check('identity not supported: flagged', sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/o/a', '1'), level='file'), weak, 'T'), True)
check('flag annotation', pk['annotations'][0]['comment'].startswith('Check the identification: the source scan (told the recipe is pkg:github/o/a) matched it in only 4 of 12 files'), True)
check('flag annotation lists the components, most files first', pk['annotations'][0]['comment'].endswith(
    '; top components: pkg:github/x/other (8 files), pkg:github/o/a (4 files)'), True)

# the dominant component of the scan, even when the resolve API did not propose it
def many(purl, k, prefix='r-1/src'):
    return [(f'{prefix}/{purl.rsplit("/", 1)[-1]}{i}.c', match(purl)) for i in range(k)]


uuid_scan = scan_of(many('pkg:github/karelzak/util-linux', 18) + many('pkg:deb/debian/ghc-cvs', 2))
info_u = sy.Identification(identity=None, level=None, cands=[dict(cand('pkg:github/fork/other', '1'), name_match=False)])
got = sy.confirm_by_scan(info_u, uuid_scan, 'util-linux-libuuid', '2.39.3')
check('not proposed: accepted, with the recipe version', (got, info_u.level, info_u.scan_share),
      ({'purl': 'pkg:github/karelzak/util-linux', 'version': '2.39.3', 'matched_by': 'scan'}, 'scan', (18, 20)))
note_u = sy.resolution_note(replace(info_u, result=None, how='MD5 of x', download=dl('https://h/util-linux-2.39.3.tar.xz')))
check('not proposed: the identification note says so', note_u,
      'Identified by SCANOSS as pkg:github/karelzak/util-linux@2.39.3: the source scan matched it in most files (the source file '
      'and URL alone did not identify it) (source util-linux-2.39.3.tar.xz, MD5 of x); other candidates (1 in total): '
      'pkg:github/fork/other@1 (matched by MD5, version exact); not proposed by the resolve API: the source scan matched it in '
      "18 of 20 files; the version is the recipe's, as the scan names the component but not reliably its version")


def not_proposed(records, name='r', version='1'):
    info_ = sy.Identification(identity=None, level=None, cands=[])
    return sy.confirm_by_scan(info_, scan_of(records), name, version), info_.level


check('not proposed: named exactly as the recipe, half of the files is enough; named like it, 70% is needed',
      [not_proposed(many('pkg:github/json-c/json-c', 6) + many('pkg:github/x/other', 4), 'json-c')[1],
       not_proposed(many('pkg:github/x/mc-old', 6) + many('pkg:github/x/other', 4), 'mc')[1],
       not_proposed(many('pkg:github/x/mc-old', 8) + many('pkg:github/x/other', 2), 'mc')[1]],
      ['scan', None, 'scan'])
check('not proposed: copies under the same name count together (4 + 3 of 12); named by the copy with most files',
      not_proposed(many('pkg:github/m/icu', 4) + many('pkg:github/u/icu', 3, 'r-1/lib') + many('pkg:github/x/other', 5), 'icu'),
      ({'purl': 'pkg:github/m/icu', 'version': '1', 'matched_by': 'scan'}, 'scan'))
info_c = sy.Identification(identity=None, level=None, cands=[cand('pkg:github/u/icu', '1', 'url_rule')])
check('a resolve candidate the URL names, among the copies, names the project',
      (sy.confirm_by_scan(info_c, scan_of(many('pkg:github/m/icu', 5) + many('pkg:github/u/icu', 2, 'r-1/lib') + many('pkg:github/x/other', 5)), 'icu', '1')
       or {}).get('purl'), 'pkg:github/u/icu')
info_h = sy.Identification(identity=None, level=None, cands=[cand('pkg:github/mirror/icu', '1', 'md5')])
check('a candidate found by the hash alone does not name the project: the copy with most files does',
      (sy.confirm_by_scan(info_h, scan_of(many('pkg:github/u/icu', 5) + many('pkg:github/mirror/icu', 2, 'r-1/lib') + many('pkg:github/x/other', 5)), 'icu', '1')
       or {}).get('purl'), 'pkg:github/u/icu')
check('names compared in lower case: an upper-case PURL name is the same name',
      (sy.same_name('pkg:cpan/ADAMK/Test-NoWarnings', 'libtest-nowarnings-perl'), sy.exact_name('pkg:github/X/JSON-C', 'json-c')), (True, True))
check('not proposed: python3 repackaging at 24% stays out',
      not_proposed(many('pkg:github/deadsnakes/python3.12-nightly', 24) + many('pkg:github/python/cpython', 23)
                   + [(f'r-1/x{i}.c', match(f'pkg:github/x/c{i}')) for i in range(53)], 'python3'), (None, None))
check('not proposed: 3 files are too few, even all matching', not_proposed(many('pkg:github/x/iw', 3), 'iw'), (None, None))
check('not proposed: a kernel spread over many components stays out',
      not_proposed(many('pkg:github/colinianking/linux-next', 18) + [(f'r-1/k{i}.c', match(f'pkg:github/k/linux{i}')) for i in range(82)],
                   'linux-imx'), (None, None))
check('not proposed: a collection with another name stays out',
      not_proposed(many('pkg:github/lingmoos/lingmo-system-build', 12), 'iw'), (None, None))
check('not proposed: share at the threshold accepted', not_proposed(many('pkg:github/eggert/tz', 7) + many('pkg:github/o/x', 3), 'tzdata')[1],
      'scan')
check('not proposed: share below the threshold stays out',
      not_proposed(many('pkg:github/eggert/tz', 6) + [(f'r-1/o{i}.c', match(f'pkg:github/o/x{i}')) for i in range(4)], 'tzdata'), (None, None))
check('not proposed: share counted without vendored files',
      not_proposed(many('pkg:github/eggert/tz', 10) + many('pkg:github/v/v', 30, 'r-1/vendor'), 'tzdata')[1], 'scan')
check('proposed candidate: half of the files is enough, any number of files',
      sy.confirm_by_scan(sy.Identification(identity=None, cands=[cand('pkg:github/o/r', '1')]), scan_of(many('pkg:github/o/r', 2) + many('pkg:github/z/z', 2)),
                         'r', '1')['purl'], 'pkg:github/o/r')
check('same name', [sy.same_name(p_, n_) for p_, n_ in (('pkg:github/eggert/tz', 'tzdata'), ('pkg:github/karelzak/util-linux', 'util-linux-libuuid'),
                                                       ('pkg:pypi/cffi', 'python3-cffi'), ('pkg:github/o/radio-utils', 'fwconf'),
                                                       ('pkg:github/lingmoos/lingmo-system-build', 'iw'), ('pkg:github/x/Zlib@1', 'zlib'))],
      [True, True, True, False, False, True])
scan_ident = {'purl': 'pkg:github/karelzak/util-linux', 'version': '2.39.3', 'matched_by': 'scan'}
o, lic, notes, _ = lic_case([scan_ident], {('pkg:github/karelzak/util-linux', '2.39.3'): lic_item('2.39.3', None, ['GPL-2.0'])})
check('not proposed: licenses of the recipe version are used', (o, lic, [r[3]['components'] for r in Mock.requests]),
      ('license API (first candidate)', 'GPL-2.0', [[{'purl': 'pkg:github/karelzak/util-linux', 'requirement': '2.39.3'}]]))
o, lic, notes, _ = lic_case([scan_ident], {})
check('not proposed: SCANOSS without that version, nothing concluded', (o, lic, notes), (None, 'NOASSERTION', []))

# vendored dependencies (cargo_home/, vendor/, ...) do not count when checking an identification
check('vendored paths', [sy.is_vendored(x) for x in ('c-1/cargo_home/bitbake/libc-0.2/src/a.rs', 'c-1/src/a.c', 'c-1/vendor.c',
                                                   'c-1/External/x/a.c', 'node_modules/a/i.js', 'vendor', 'c-1/third-party/a.c')],
      [True, False, False, True, True, False, True])
crypto = scan_of([(f'cryptography-42/src/f{i}.py', match('pkg:github/pyca/cryptography')) for i in range(3)]
                 + [('cryptography-42/src/x.py', match('pkg:github/other/x'))]
                 + [(f'cargo_home/bitbake/libc-0.2/f{i}.rs', match('pkg:github/rust-lang/libc')) for i in range(20)])
check('read_scan: own files and components', (crypto.files, crypto.own_files, dict(crypto.own_components)),
      (24, 4, {'pkg:github/pyca/cryptography': 3, 'pkg:github/other/x': 1}))
check('component share: vendored files left out', sy.component_share(crypto, 'pkg:github/pyca/cryptography'), (3, 4))
pk = {'name': 'c'}
ident_c = sy.Identification(identity=cand('pkg:github/pyca/cryptography', '42'), level='file')
check('identity check: vendored crates do not make it doubtful', (sy.check_identity_scan(pk, ident_c, crypto, 'T'), pk), (False, {'name': 'c'}))
check('vendored files still count as code from other components', sy.other_components(crypto, ['c', 'cryptography']),
      [('pkg:github/rust-lang/libc', 20), ('pkg:github/other/x', 1)])
all_vendored = scan_of([(f'vendor/v{i}.go', match('pkg:github/other/v')) for i in range(5)])
check('every file vendored: share (0, 0), not flagged',
      (sy.component_share(all_vendored, 'pkg:github/o/a'), sy.check_identity_scan(pk, ident_c, all_vendored, 'T'), pk), ((0, 0), False, {'name': 'c'}))
own_external = scan_of([(f'ossl-3/external/perl/f{i}.pm', match('pkg:github/openssl/openssl')) for i in range(6)]
                       + [(f'ossl-3/crypto/f{i}.c', match('pkg:github/openssl/openssl')) for i in range(2)]
                       + [(f'ossl-3/crypto/g{i}.c', match('pkg:github/fork/ossl')) for i in range(3)])
check('own code in a directory named external: counted when that gives a higher share',
      (sy.component_share(own_external, 'pkg:github/openssl/openssl'),
       sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/openssl/openssl', '3'), level='file'), own_external, 'T')),
      ((8, 11), False))
doubtful = scan_of([(f'd-1/a{i}.c', match('pkg:github/o/d')) for i in range(4)] + [(f'd-1/b{i}.c', match('pkg:github/x/y')) for i in range(8)]
                   + [('d-1/vendor/v.c', match('pkg:github/x/y'))])
pk = {'name': 'd'}
check('flag with vendored files says how many were left out',
      (sy.check_identity_scan(pk, sy.Identification(identity=cand('pkg:github/o/d', '1'), level='file'), doubtful, 'T'), pk['annotations'][0]['comment']),
      (True, 'Check the identification: the source scan (told the recipe is pkg:github/o/d) matched it in only 4 of 12 files '
             '(1 files under vendored-dependency directories left out); top components: pkg:github/x/y (8 files), pkg:github/o/d (4 files)'))

# main() with --sources: identity passed as --identify, results reused on a second run.
# Only shipped recipes are scanned, so b is installed too from here on (it is build-only above).
image_doc = json.loads(json.dumps(docs[0]))
image_doc['relationships'].append({'spdxElementId': 'SPDXRef-Image-x', 'relationshipType': 'CONTAINS',
                                   'relatedSpdxElement': 'DocumentRef-b:SPDXRef-Package-b'})
with open(os.path.join(spdx_dir, '0.spdx.json'), 'w') as f:
    json.dump(image_doc, f)
with open(os.path.join(spdx_dir, 'ship-b.spdx.json'), 'w') as f:
    json.dump({'name': 'b', 'packages': [{'SPDXID': 'SPDXRef-Package-b', 'name': 'b'}], 'relationships': [
        {'spdxElementId': 'SPDXRef-Package-b', 'relationshipType': 'GENERATED_FROM',
         'relatedSpdxElement': 'DocumentRef-recipe-b:SPDXRef-Recipe-b'}]}, f)
clear_scan_log()
env_scan = {**env, 'PATH': scan_bin + os.pathsep + os.environ.get('PATH', '')}
Mock.answers = {'s1': [cand('pkg:github/o/a', '1'), cand('pkg:deb/debian/a', '1')]}
Mock.licenses = {('pkg:deb/debian/a', '1'): lic_item('1', 'MIT', ['MIT'])}
run_scan_dir = os.path.join(e2e, 'run-scans')
out2 = os.path.join(e2e, 'out2.json')


def run_sources(*extra):
    if os.path.exists(out2):
        os.remove(out2)
    return subprocess.run([sys.executable, '-I', SCRIPT, spdx_dir, '--api-url', BASE, '--sources', src_root,
                           '--scan-dir', run_scan_dir, '-o', out2, *extra], env=env_scan, capture_output=True, text=True, cwd=e2e)


for attempt in range(2):
    p_ = run_sources()
    check(f'main --sources run {attempt}', p_.returncode, 0)
check('main --sources: each recipe scanned once, identity as --identify', scan_calls(),
      [['a', {'components': [{'purl': 'pkg:github/o/a'}]}, False, ['m0.c', 'm1.c', 'm2.c', 'm3.c']], ['b-2.0', None, False, ['b.c']]])
check('main --sources: summary', '(0 scanned, 2 reused, 0 failed)' in p_.stderr and 'Recipes scanned' in p_.stderr, True)
summary = p_.stderr[p_.stderr.index('Summary'):]
rows = summary_rows(summary)
check('main --sources: scan rows of the summary', {k: rows.get(k) for k in (
    'Recipes scanned', 'scan confirms the license', 'scan finds other licenses', 'No sources under --sources')},
    {'Recipes scanned': '2', 'scan confirms the license': '0', 'scan finds other licenses': '0', 'No sources under --sources': '0'})
check('main --sources: nothing failed, nothing listed', 'Scan failed' in summary, False)
check('main --sources: scan evidence annotated', any(a['comment'].startswith('Source scan: 4 files')
                                                     for a in package(json.load(open(out2)), 'SPDXRef-Recipe-a')['annotations']), True)

# one recipe's scan fails: the run goes on, writes the SBOM and lists the recipe; the next run retries it
with open(os.path.join(src_root, 'b-2.0', 'new.c'), 'w') as f:  # a changed tree: b is scanned again
    f.write('int b;\n')
with open(os.path.join(src_root, 'b-2.0', 'FAIL'), 'w') as f:
    f.write('x')
clear_scan_log()
p_ = run_sources()
check('main, one scan fails: the run still succeeds', (p_.returncode, os.path.exists(out2)), (0, True))
sbom2 = json.load(open(out2))
check('main, one scan fails: only the new files of that recipe were scanned', [c[1:] for c in scan_calls()],
      [[None, False, ['FAIL', 'new.c']]])
check('main, one scan fails: progress', ('scan failed, skipped' in p_.stderr, '(0 scanned, 1 reused, 1 failed)' in p_.stderr), (True, True))
summary = p_.stderr[p_.stderr.index('Summary'):]
check('main, one scan fails: listed in the summary', 'Scan failed, run again to retry (1):\n  b\n' in summary, True)
rows = summary_rows(summary)
check('main, one scan fails: counted as not scanned', rows.get('Recipes scanned'), '1')
check('main, one scan fails: the other recipe keeps its scan and license',
      (package(sbom2, 'SPDXRef-Recipe-a')['licenseConcluded'],
       any(a['comment'].startswith('Source scan: 4 files') for a in package(sbom2, 'SPDXRef-Recipe-a')['annotations'])),
      ('MIT', True))
check('main, one scan fails: the failed recipe is in the SBOM, without scan notes',
      [a['comment'] for a in package(sbom2, 'SPDXRef-Recipe-b').get('annotations', []) if 'source scan' in a['comment'].lower()], [])
os.remove(os.path.join(src_root, 'b-2.0', 'FAIL'))
clear_scan_log()
p_ = run_sources()
check('main, after the failure: retried and clean; the failed scan left nothing in the cache',
      (p_.returncode, [c[3] for c in scan_calls()], '(1 scanned, 1 reused, 0 failed)' in p_.stderr, 'Scan failed' in p_.stderr),
      (0, [['new.c']], True, False))

# a recipe identified by its own scan is scanned a second time, with that component as --identify
Mock.answers = {'s1': [cand('pkg:github/o/a', '1', 'name')]}  # a name match alone is not safe
clear_scan_log()
p_ = run_sources()
check('second pass: first without --identify; with the component, its files are already in that cache',
      [c[:2] for c in scan_calls()], [['a', None]])
check('second pass: the result with the component as context is written',
      sorted(sy.read_json(os.path.join(run_scan_dir, 'a_1.identified.json'))), ['m0.c', 'm1.c', 'm2.c', 'm3.c'])
check('second pass: said in the progress', 'a: identified by its scan; scan with that component as context done' in p_.stderr, True)
check('second pass: recipe identified by source scan', summary_rows(p_.stderr[p_.stderr.index('Summary'):]).get('source scan'), '1')
clear_scan_log()
p_ = run_sources()
check('second pass: both scans reused on the next run', (scan_calls(), 'context reused' in p_.stderr), ([], True))

# a component the resolve API did not propose, found by the scan in most files: identified, scanned again with it
Mock.answers = {}
set_matches(src_a, ['pkg:github/o/a'] * 10 + ['pkg:github/x/other'])
clear_scan_log()
p_ = run_sources()
check('not proposed, end to end: scanned again with the component as context; only new files each time',
      [c[1:] for c in scan_calls()], [[None, False, [f'm{i}.c' for i in (10, 3, 4, 5, 6, 7, 8, 9)]],
                                      [{'components': [{'purl': 'pkg:github/o/a'}]}, False, [f'm{i}.c' for i in (10, 3, 4, 5, 6, 7, 8, 9)]]])
notes_a = [a['comment'] for a in package(json.load(open(out2)), 'SPDXRef-Recipe-a')['annotations']]
check('not proposed, end to end: annotated and counted', (any('not proposed by the resolve API: the source scan matched it in 10 of 11 files'
                                                              in n_ for n_ in notes_a),
                                                          summary_rows(p_.stderr[p_.stderr.index('Summary'):]).get('source scan')), (True, '1'))

# the summary says why a recipe is listed: an identification the scan does not support, matches spread over components
Mock.answers = {'s1': [cand('pkg:github/o/a', '1')]}  # identified by the file's hash
set_matches(src_a, ['pkg:github/o/a'] * 3 + ['pkg:github/x/other'] * 9)
p_ = run_sources()
check('summary: flagged identification says what the scan points to',
      'a: identified as pkg:github/o/a (3 of 12 files); the scan points to pkg:github/x/other (9 files)' in p_.stderr, True)
Mock.answers = {'s1': [cand('pkg:github/fork/a', '1', 'name')]}  # a candidate the scan does not match
p_ = run_sources()
check('summary: spread matches say the component with most files',
      'a: 2 components; most files in pkg:github/x/other (9 of 12)' in p_.stderr, True)

# the recipe that builds the kernel is not scanned unless --scan-kernel; an out-of-tree module recipe is
def kernel_docs(recipe, packages):
    return [{'name': p_, 'packages': [{'SPDXID': f'SPDXRef-Package-{p_}', 'name': p_}], 'relationships': [
        {'spdxElementId': f'SPDXRef-Package-{p_}', 'relationshipType': 'GENERATED_FROM',
         'relatedSpdxElement': f'DocumentRef-recipe-{recipe}:SPDXRef-Recipe-{recipe}'}]} for p_ in packages] + [
        {'name': f'recipe-{recipe}', 'packages': [{'SPDXID': f'SPDXRef-Recipe-{recipe}', 'name': recipe, 'versionInfo': '6.6'}],
         'relationships': []}]


k_docs = (kernel_docs('linux-imx', ['kernel-6.6.23-imx-g1', 'kernel-module-dummy-6.6.23-imx-g1', 'kernel-modules'])
          + kernel_docs('mod-example', ['kernel-module-example-6.6.23-imx-g1'])
          + kernel_docs('linux-yocto', ['kernel-image-zimage-6.6.23'])
          + kernel_docs('kernel-module-recipe', ['kernel-module-x-1']))
k_image = sy.Image(installed=[], packages={}, pkg_recipe={})
for d_ in k_docs:
    for p_ in d_['packages']:
        k_image.packages[p_['SPDXID']] = sy.YoctoPackage(spdx=p_)
    for r_ in d_['relationships']:
        k_image.pkg_recipe[r_['spdxElementId']] = sy.local_id(r_['relatedSpdxElement'])
check('kernel recipes: by the packages they produce; two kernels; not module recipes', sorted(sy.kernel_recipes(k_image)),
      ['SPDXRef-Recipe-linux-imx', 'SPDXRef-Recipe-linux-yocto'])
check('kernel recipes: none in an image without a kernel', sy.kernel_recipes(sy.Image(packages={}, pkg_recipe={})), set())
check('kernel package names', [bool(sy.KERNEL_PACKAGE.match(n_)) for n_ in (
    'kernel-6.6.23-imx-g1', 'kernel-image-zimage-6.6', 'kernel-image', 'kernel-base', 'kernel-modules', 'kernel-vmlinux',
    'kernel-module-example-6.6', 'kernel-devsrc', 'kernel-modules-extra', 'linux-firmware', 'mykernel-6')],
      [True, True, True, True, True, True, False, False, False, False, False])
image_doc['relationships'] += [{'spdxElementId': 'SPDXRef-Image-x', 'relationshipType': 'CONTAINS',
                                'relatedSpdxElement': f'DocumentRef-k:SPDXRef-Package-{n_}'}
                               for n_ in ('kernel-6.6.23-imx-g1', 'kernel-module-example-6.6.23-imx-g1')]
with open(os.path.join(spdx_dir, '0.spdx.json'), 'w') as f:
    json.dump(image_doc, f)
for i, d_ in enumerate(kernel_docs('linux-imx', ['kernel-6.6.23-imx-g1']) + kernel_docs('mod-example', ['kernel-module-example-6.6.23-imx-g1'])):
    with open(os.path.join(spdx_dir, f'k{i}.spdx.json'), 'w') as f:
        json.dump(d_, f)
for d_ in ('linux-imx', 'mod-example'):
    os.makedirs(os.path.join(src_root, d_))
    with open(os.path.join(src_root, d_, 'k.c'), 'w') as f:
        f.write(f'int {d_.replace("-", "_")};\n')
clear_scan_log()
p_ = run_sources()
k_sbom = json.load(open(out2))
summary = p_.stderr[p_.stderr.index('Summary'):]
check('kernel: not scanned by default; the module recipe is', (p_.returncode, sorted(c[0] for c in scan_calls())), (0, ['mod-example']))
check('kernel: said in the SBOM', [a['comment'] for a in package(k_sbom, 'SPDXRef-Recipe-linux-imx').get('annotations', [])],
      ['Source scan skipped: this recipe builds the Linux kernel; run with --scan-kernel to scan it',
       'Kernel patches not checked: the SPDX gives no git commit for its source'])
check('kernel: said in the summary', (summary_rows(summary).get('Kernel, not scanned (--scan-kernel)'),
                                      'Kernel not scanned; --scan-kernel scans it (1):\n  linux-imx\n' in summary), ('1', True))
check('kernel: not counted as missing sources', summary_rows(summary).get('No sources under --sources'), '0')
clear_scan_log()
p_ = run_sources('--scan-kernel')
check('kernel: --scan-kernel scans it', (p_.returncode, [c[0] for c in scan_calls()], 'Kernel not scanned' in p_.stderr), (0, ['linux-imx'], False))

# ---------------------------------------------------------------- what the patches of a build add to the kernel
check('added blocks: lines that look like diff headers; no newline at the end; deletions only', sy.added_blocks(
    'diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n@@ -3 +3,2 @@ int f()\n-old\n\\ No newline at end of file\n+++ b/not-a-file\n+@@ -1 +1 @@\n'
    '@@ -9,2 +10,0 @@\n-a\n-b\ndiff --git a/y.c b/y.c\n--- a/y.c\n+++ b/y.c\n@@ -0,0 +1 @@\n+z\n\\ No newline at end of file\n'),
      [('x.c', 3, ['++ b/not-a-file', '@@ -1 +1 @@']), ('y.c', 1, ['z'])])


def run_git(*a):
    subprocess.run(['git', *a], check=True, capture_output=True)


def tree_state(directory):
    return sorted((os.path.join(r, n), os.path.getmtime(os.path.join(r, n))) for r, _, ns in os.walk(directory) for n in ns)


kp = os.path.join(e2e, 'kp')
kp_work, kp_dl, kp_src = (os.path.join(kp, n) for n in ('work', 'dl', 'src'))
kp_clone = os.path.join(kp_dl, 'git2', 'git.example.com.8443.group.linux.git')
kp_tree = os.path.join(kp_src, 'linux-imx', 'linux-6.6')  # the sources Yocto archives: the kernel one level down
for d_ in ('drivers/net', 'kernel', 'include'):
    os.makedirs(os.path.join(kp_work, d_))
base_lines = [f'line {i}' for i in range(40)]
for name_ in ('Makefile', 'Kconfig', 'drivers/net/veth.c', 'kernel/fork.c', 'include/big.h', 'kernel/same.c'):
    with open(os.path.join(kp_work, name_), 'w') as f:
        f.write('\n'.join(base_lines) + '\n')
run_git('init', '-q', kp_work)
run_git('-C', kp_work, 'add', '-A')
run_git('-C', kp_work, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'v6.6')
kp_commit = subprocess.run(['git', '-C', kp_work, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
os.makedirs(os.path.dirname(kp_clone))
run_git('clone', '-q', '--bare', kp_work, kp_clone)
shutil.copytree(kp_work, kp_tree, ignore=shutil.ignore_patterns('.git'))
with open(os.path.join(kp_src, 'linux-imx', '0001-new-driver.patch'), 'w') as f:  # beside the kernel: not part of it
    f.write('pkg:github/not/seen\n')
os.makedirs(os.path.join(kp_tree, '.kernel-meta'))
with open(os.path.join(kp_tree, '.kernel-meta', 'x.cfg'), 'w') as f:
    f.write('pkg:github/not/seen\n')


def kernel_change(path_, text):
    os.makedirs(os.path.dirname(os.path.join(kp_tree, path_)), exist_ok=True)
    with open(os.path.join(kp_tree, path_), 'w') as f_:
        f_.write(text)


def with_block(n, first='pkg:github/o/sds'):
    """The base file with n lines added after its line 10."""
    return '\n'.join([*base_lines[:10], first, *(f'added {i}' for i in range(n - 1)), *base_lines[10:]]) + '\n'


kernel_change('drivers/misc/new/main.c', 'pkg:github/o/driver main\n')
kernel_change('drivers/misc/new/own.c', 'int own;\n')
kernel_change('drivers/net/veth.c', with_block(12))
kernel_change('kernel/fork.c', with_block(3))
kernel_change('include/big.h', '\n'.join(base_lines[5:]) + '\n')  # lines removed only


def kernel_entry(location):
    return sy.YoctoPackage(spdx={'name': 'linux-imx'}, downloads=[{'downloadLocation': location}])


kp_location = f'git+https://git.example.com:8443/group/linux.git@{kp_commit}'
check('kernel patches: the clone and commit to compare with', sy.original_sources(kernel_entry(kp_location), kp_dl), (kp_clone, kp_commit))
check('kernel patches: why there is nothing to compare with', [
    exit_of(sy.original_sources, kernel_entry(kp_location), None),
    exit_of(sy.original_sources, kernel_entry(kp_location.replace('/group/', '/other/')), kp_dl),
    exit_of(sy.original_sources, kernel_entry('https://h/linux-6.6.tar.xz'), kp_dl)], [
    "give the build's DL_DIR with --downloads",
    'its git clone, git2/git.example.com.8443.other.linux.git, is not in --downloads',
    'the SPDX gives no git commit for its source'])
clone_before = tree_state(kp_clone)
with tempfile.TemporaryDirectory() as parts:
    changes = sy.collect_changes({}, os.path.join(kp_src, 'linux-imx'), kp_clone, kp_commit, parts)
    check('kernel patches: new files, modified files, blocks', (changes.new, changes.modified, changes.blocks, changes.short_blocks), (
        ['drivers/misc/new/main.c', 'drivers/misc/new/own.c'], ['drivers/net/veth.c', 'kernel/fork.c'],
        {'drivers/net/veth.c.added-11-22.c': 'drivers/net/veth.c lines 11-22'}, 1))
    check('kernel patches: what is scanned', sorted(sy.hash_files(parts)),
          ['drivers/misc/new/main.c', 'drivers/misc/new/own.c', 'drivers/net/veth.c.added-11-22.c'])
    with open(os.path.join(parts, 'drivers/net/veth.c.added-11-22.c')) as f:
        check('kernel patches: a block has only the added lines', f.read().splitlines(),
              ['pkg:github/o/sds', *(f'added {i}' for i in range(11))])
check('kernel patches: the clone in DL_DIR is not changed', tree_state(kp_clone) == clone_before, True)
with tempfile.TemporaryDirectory() as parts:
    check('kernel patches: a commit the clone does not have', (
        exit_of(sy.collect_changes, {}, os.path.join(kp_src, 'linux-imx'), kp_clone, '0123456789' * 4, parts) or '').startswith('git ls-tree failed: '), True)
    os.makedirs(os.path.join(parts, 'other', 'src'))
    check('kernel patches: other sources than the commit', exit_of(sy.collect_changes, {}, os.path.join(parts, 'other'), kp_clone, kp_commit, parts),
          'its sources do not look like that commit')

# the archive of another machine's kernel, in the folder the machines of one build directory share
check('verification code: as the SPDX defines it (sorted SHA1s)', sy.verification_code(os.path.join(kp_tree, 'drivers')),
      hashlib.sha1(''.join(sorted(hashlib.sha1(open(os.path.join(kp_tree, 'drivers', n), 'rb').read()).hexdigest() for n in (
          'net/veth.c', 'misc/new/main.c', 'misc/new/own.c'))).encode()).hexdigest())
kp_archive = os.path.join(kp, 'recipe-linux-imx.tar.zst')
with subprocess.Popen(['zstd', '-q', '-o', kp_archive], stdin=subprocess.PIPE) as z, tarfile.open(fileobj=z.stdin, mode='w|') as t:
    t.add(os.path.join(kp_src, 'linux-imx'), arcname='')
this_code = {'packageVerificationCode': {'packageVerificationCodeValue': sy.verification_code(os.path.join(kp_src, 'linux-imx'))}}
other_code = {'packageVerificationCode': {'packageVerificationCodeValue': '0' * 40}}
with tempfile.TemporaryDirectory() as parts:
    check('kernel patches: the archive of this image', len(sy.collect_changes(this_code, kp_archive, kp_clone, kp_commit, parts).new), 2)
with tempfile.TemporaryDirectory() as parts:
    check("kernel patches: another machine's archive is refused, nothing to scan",
          (exit_of(sy.collect_changes, other_code, kp_archive, kp_clone, kp_commit, parts), os.listdir(parts)),
          ('the sources under --sources are not the ones of this image (another machine or build replaced them?); '
           'run this script before the next build', []))

kernel_doc = kernel_docs('linux-imx', ['kernel-6.6.23-imx-g1'])[1]
kernel_doc['packages'].append({'SPDXID': 'SPDXRef-Download-linux-imx-1', 'name': 'linux-imx-source-1', 'downloadLocation': kp_location})
with open(os.path.join(spdx_dir, 'k1.spdx.json'), 'w') as f:
    json.dump(kernel_doc, f)
shutil.rmtree(os.path.join(src_root, 'linux-imx'))
shutil.copytree(os.path.join(kp_src, 'linux-imx'), os.path.join(src_root, 'linux-imx'))


def kernel_notes():
    return [a['comment'] for a in package(json.load(open(out2)), 'SPDXRef-Recipe-linux-imx')['annotations'] if 'ernel patches' in a['comment']]


clear_scan_log()
p_ = run_sources('--downloads', os.path.relpath(kp_dl, e2e), '--tmp-dir', '.')  # relative paths, as in a CI job
check('kernel patches: only what they add is scanned', (p_.returncode, [c[1:] for c in scan_calls()]),
      (0, [[None, False, ['drivers/misc/new/main.c', 'drivers/misc/new/own.c', 'drivers/net/veth.c.added-11-22.c']]]))
check('kernel patches: annotations', kernel_notes(), [
    f'Kernel patches: compared with its original commit {kp_commit}, this kernel has 2 new and 2 modified files (blocks of added '
    'lines scanned: 1; shorter than 8 lines, not scanned: 1). New files: drivers/misc/new/main.c, drivers/misc/new/own.c. '
    'Modified files: drivers/net/veth.c, kernel/fork.c',
    'Code from other components found in what the kernel patches add: pkg:github/o/driver (no license declared): drivers/misc/new/main.c; '
    'pkg:github/o/sds (no license declared): drivers/net/veth.c lines 11-22. New files and blocks that match no component: 1 of 3 '
    '(your own code, code SCANOSS does not know, or too short to be recognised: blocks under 20 lines may not be)'])
check('kernel patches: the summary', 'What the patches add to the kernel (details in its annotations) (1):\n  linux-imx: 2 new files, 2 modified; '
      'code from pkg:github/o/driver (1), pkg:github/o/sds (1)\n' in p_.stderr, True)
k_out = package(json.load(open(out2)), 'SPDXRef-Recipe-linux-imx')
check('kernel patches: neither the license nor the PURL comes from them', (k_out['licenseConcluded'], 'driver' in (get_purl(k_out) or '')), ('NOASSERTION', False))
clear_scan_log()
p_ = run_sources('--downloads', kp_dl)
check('kernel patches: nothing changed, nothing scanned again', (scan_calls(), len(kernel_notes())), ([], 2))
kernel_change('drivers/misc/new/more.c', 'pkg:github/o/driver more\n')
shutil.copy(os.path.join(kp_tree, 'drivers/misc/new/more.c'), os.path.join(src_root, 'linux-imx/linux-6.6/drivers/misc/new/more.c'))
p_ = run_sources('--downloads', kp_dl)
check('kernel patches: a new patch, only its file is scanned', [c[3] for c in scan_calls()], [['drivers/misc/new/more.c']])
with open(os.path.join(src_root, 'linux-imx/linux-6.6/drivers/misc/new/FAIL'), 'w') as f:
    f.write('x')
p_ = run_sources('--downloads', kp_dl)
check('kernel patches: a failed scan is listed, the run goes on', (p_.returncode, 'linux-imx (patches)' in p_.stderr), (0, True))
p_ = run_sources()
check('kernel patches: without --downloads, the reason is given', (p_.returncode, kernel_notes(), 'Kernel patches not checked (1):\n' in p_.stderr),
      (0, ["Kernel patches not checked: give the build's DL_DIR with --downloads"], True))
shutil.rmtree(os.path.join(src_root, 'linux-imx'))
shutil.copytree(kp_work, os.path.join(src_root, 'linux-imx'), ignore=shutil.ignore_patterns('.git'))
clear_scan_log()
p_ = run_sources('--downloads', kp_dl)
check('kernel patches: a kernel without patches', (scan_calls(), kernel_notes()), ([], [
    f'Kernel patches: compared with its original commit {kp_commit}, this kernel has no new files and no added lines']))

clear_scan_log()
p_ = run_sources('--scanner', 'scanoss-cli', '--scanoss-cli', os.path.join(scan_bin, 'scanoss-cli'))
check('main --scanner scanoss-cli: every recipe scanned with it, the kernel still skipped',
      (p_.returncode, sorted({c[0] for c in scan_calls()}), 'Kernel not scanned' in p_.stderr), (0, ['cli'], True))
p_ = run_sources('--scanner', 'other')
check('main --scanner: only the two scanners', (p_.returncode, 'invalid choice' in p_.stderr), (2, True))

server.shutdown()

# ---------------------------------------------------------------- older Yocto (Honister): no Download packages
def honister_docs(location):
    return [
        {'name': 'img', 'packages': [{'SPDXID': 'SPDXRef-Image-img', 'name': 'img'}],
         'relationships': [{'spdxElementId': 'SPDXRef-Image-img', 'relationshipType': 'CONTAINS',
                            'relatedSpdxElement': 'DocumentRef-p:SPDXRef-Package-foo'}]},
        {'name': 'foo', 'packages': [{'SPDXID': 'SPDXRef-Package-foo', 'name': 'foo', 'licenseDeclared': 'MIT'}],
         'relationships': [{'spdxElementId': 'SPDXRef-Package-foo', 'relationshipType': 'GENERATED_FROM',
                            'relatedSpdxElement': 'DocumentRef-r:SPDXRef-Recipe-foo'}]},
        {'name': 'recipe-foo', 'relationships': [],
         'packages': [{'SPDXID': 'SPDXRef-Recipe-foo', 'name': 'foo', 'versionInfo': '1.0', 'licenseDeclared': 'MIT',
                       'downloadLocation': location}]},
    ]


h_img = sy.read_yocto(honister_docs('https://github.com/o/foo/archive/v1.0.tar.gz;downloadfilename=foo-1.0.tar.gz'))
h_rec = h_img.packages['SPDXRef-Recipe-foo']
check('honister: the recipe location becomes its download', [d['downloadLocation'] for d in h_rec.downloads],
      ['https://github.com/o/foo/archive/v1.0.tar.gz;downloadfilename=foo-1.0.tar.gz'])
check('honister: main download', sy.main_download(h_rec), 0)
check('honister: file looked up by downloadfilename', sy.source_filename(h_rec.downloads[0]['downloadLocation']), 'foo-1.0.tar.gz')
h_sources, _ = sy.resolve_requests({'SPDXRef-Recipe-foo': h_rec})
check('honister: URL sent without params', h_sources,
      [{'id': 's1', 'url': 'https://github.com/o/foo/archive/v1.0.tar.gz', 'name': 'foo', 'version': '1.0'}])
check('honister: SBOM location without params', sy.out_package(h_rec, {})['downloadLocation'],
      'https://github.com/o/foo/archive/v1.0.tar.gz')
h_git = sy.read_yocto(honister_docs('git://github.com/o/foo.git;protocol=https;branch=main')).packages['SPDXRef-Recipe-foo']
check('honister git: URL sent', sy.resolve_requests({'r': h_git})[0][0]['url'], 'git://github.com/o/foo.git')
check('honister git: generic PURL', sy.sbom_purl(h_git), 'pkg:generic/foo@1.0?vcs_url=git://github.com/o/foo.git')
h_none = sy.read_yocto(honister_docs('NOASSERTION')).packages['SPDXRef-Recipe-foo']
check('honister: NOASSERTION is no download', h_none.downloads, [])
h_cred = sy.read_yocto(honister_docs('https://u:tok@internal.example/foo-1.0.tar.gz;name=a')).packages['SPDXRef-Recipe-foo']
check('honister: credentials are neither sent nor written',
      (sy.resolve_requests({'r': h_cred})[0], sy.out_package(h_cred, {})['downloadLocation']), ([], 'NOASSERTION'))
check('clean_location', [sy.clean_location(x) for x in ('', None, 'NOASSERTION', 'git+https://h/r.git@abc', 'http://h/a.tgz;name=x')],
      ['NOASSERTION', 'NOASSERTION', 'NOASSERTION', 'git+https://h/r.git@abc', 'http://h/a.tgz'])

# ---------------------------------------------------------------- other components inside a recipe
from collections import Counter  # noqa: E402

oc_rec = sy.Scan(files=10, components=Counter({'pkg:github/o/foo': 6, 'pkg:sourceforge/mirror/foo': 1,
                                              'pkg:github/libevent/libevent': 2, 'pkg:npm/jquery': 1}))
check('other components: the recipe and its namesakes are left out', sy.other_components(oc_rec, ['foo', 'foo']),
      [('pkg:github/libevent/libevent', 2), ('pkg:npm/jquery', 1)])
oc_pkg = {'name': 'foo'}
check('other components: count for an identified recipe',
      sy.note_other_components(oc_pkg, oc_rec, {'purl': 'pkg:github/o/foo'}, 'T'), 2)
check('other components: annotation', oc_pkg['annotations'][0]['comment'],
      "Code from other components found in this recipe's sources (3 of 10 files): pkg:github/libevent/libevent (2 files), "
      'pkg:npm/jquery (1 files). A match means the file is also in that component; check the files before '
      'treating it as included code')
oc_pkg2 = {'name': 'bar'}
check('other components: not identified is not counted', sy.note_other_components(oc_pkg2, oc_rec, None, 'T'), 0)
check('other components: not identified says so',
      oc_pkg2['annotations'][0]['comment'].startswith(
          "Components found in this recipe's sources (10 of 10 files; the recipe is not identified, so one may be itself): "
          'pkg:github/o/foo (6 files), pkg:github/libevent/libevent (2 files)'), True)
oc_pkg3 = {'name': 'foo'}
check('other components: none, no annotation',
      (sy.note_other_components(oc_pkg3, sy.Scan(files=3, components=Counter({'pkg:github/o/foo': 3})), None, 'T'), oc_pkg3), (0, {'name': 'foo'}))
oc_many = sy.Scan(files=40, components=Counter({f'pkg:github/x/c{i:02d}': 1 for i in range(30)}))
oc_pkg4 = {'name': 'foo'}
sy.note_other_components(oc_pkg4, oc_many, {'purl': 'pkg:github/o/foo'}, 'T')
check('other components: long lists are cut', ('pkg:github/x/c24 (1 files), and 5 more.' in oc_pkg4['annotations'][0]['comment'],
                                               'c25' in oc_pkg4['annotations'][0]['comment']), (True, False))

# Yocto's source archives (recipe-<name>.tar.zst) are extracted by the script, one at a time
if shutil_which('zstd'):
    arc_root, arc_tmp, arc_scans = (os.path.join(e2e, d) for d in ('arc-src', 'arc-tmp', 'arc-scans'))
    for d_ in (arc_root, arc_tmp, arc_scans):
        os.makedirs(d_)

    def make_archive(name, files):
        plain = os.path.join(arc_root, f'recipe-{name}.tar')
        with tarfile.open(plain, 'w') as t:
            for member_name, data in files:
                info = tarfile.TarInfo(member_name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            link = tarfile.TarInfo('pkg-1/copy.c')  # as Yocto writes them: a hard link to a path outside the archive
            link.type, link.linkname = tarfile.LNKTYPE, 'workdir/build/tmp/work/pkg/1/spdx/work/pkg-1/a.c'
            t.addfile(link)
        subprocess.run(['zstd', '-q', '-f', '--rm', plain, '-o', plain + '.zst'], check=True)
        return plain + '.zst'

    arc = make_archive('arc', [('pkg-1/a.c', b'int a;\n'), ('extra.patch', b'--- a\n'), ('../escape.txt', b'no\n'),
                               ('m0.c', b'pkg:github/o/arc 0'), ('m1.c', b'pkg:github/o/arc 1')])
    check('recipe sources: the Yocto archive', sy.recipe_sources(arc_root, 'arc', '1'), arc)
    with sy.unpacked(arc, arc_tmp) as d_:
        seen = sorted(os.path.relpath(os.path.join(r, f), d_) for r, _, fs in os.walk(d_) for f in fs)
        inside = os.path.dirname(d_) == arc_tmp
    check('archive: regular files extracted; hard link and path outside left out', (seen, inside),
          (['extra.patch', 'm0.c', 'm1.c', 'pkg-1/a.c'], True))
    check('archive: removed after use, nothing written outside', (os.listdir(arc_tmp), os.path.exists(os.path.join(e2e, 'escape.txt'))),
          ([], False))
    calls_before = len(scan_calls())
    path, reused = scan_recipe(cmd, arc, arc_scans, 'arc', '1', tmp_dir=arc_tmp)
    check('archive: scanned from the extracted copy, which is then removed',
          (reused, len(json.load(open(path))), os.listdir(arc_tmp)), (False, 4, []))
    path, reused = scan_recipe(cmd, arc, arc_scans, 'arc', '1', tmp_dir=arc_tmp)
    check('archive: reused without extracting again', (reused, len(scan_calls()) - calls_before), (True, 1))
    make_archive('arc', [('pkg-1/a.c', b'int a2;\n'), ('m0.c', b'pkg:github/o/arc 0')])
    path, reused = scan_recipe(cmd, arc, arc_scans, 'arc', '1', tmp_dir=arc_tmp)
    check('archive: a changed archive is scanned again', (reused, len(json.load(open(path)))), (False, 2))
    with open(arc, 'wb') as f:
        f.write(b'not zstd')
    check('archive: a broken archive is a failed scan, not a crash', stderr_of(scan_recipe, cmd, arc, arc_scans, 'arc', '1', tmp_dir=arc_tmp)[0], (None, False))

# the image archive through Yocto's symlink (<image>.rootfs.spdx.tar.zst -> the dated file)
import shutil  # noqa: E402
if shutil.which('zstd'):
    with tempfile.TemporaryDirectory() as tmp_link:
        with tarfile.open(os.path.join(tmp_link, 'x.tar'), 'w') as t:
            data = json.dumps({'name': 'doc'}).encode()
            info = tarfile.TarInfo('doc.spdx.json')
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        subprocess.run(['zstd', '-q', os.path.join(tmp_link, 'x.tar'), '-o', os.path.join(tmp_link, 'img-2026.spdx.tar.zst')], check=True)
        os.symlink('img-2026.spdx.tar.zst', os.path.join(tmp_link, 'img.spdx.tar.zst'))
        check('archive read through a symlink', list(sy.load_documents(os.path.join(tmp_link, 'img.spdx.tar.zst'))), [{'name': 'doc'}])

# ---------------------------------------------------------------- errors: raised inside, turned into an exit only by cli.py
check('Api: the key is not in its repr', repr(sy.Api('https://h', 'SECRET')), "Api(url='https://h')")
stops = []
for m in MODULES:
    with open(m.__file__, encoding='utf-8') as f:
        if 'sys.exit' in f.read():
            stops.append(m.__name__)
check('only cli.py ends the program', stops, ['scanoss_yocto.cli'])
with tempfile.TemporaryDirectory() as tmp_copy:
    shutil.copytree(os.path.join(os.path.dirname(SCRIPT), 'scanoss_yocto'), os.path.join(tmp_copy, 'scanoss_yocto'),
                    ignore=shutil.ignore_patterns('spdx-licenses.json', '__pycache__'))
    shutil.copy(SCRIPT, tmp_copy)
    p = subprocess.run([sys.executable, os.path.join(tmp_copy, 'scanoss-yocto.py'), '--help'], capture_output=True, text=True)
    check('no license list: --help still works', (p.returncode, p.stderr), (0, ''))
    p = subprocess.run([sys.executable, os.path.join(tmp_copy, 'scanoss-yocto.py'), spdx_dir, '--api-url', CLOSED],
                       capture_output=True, text=True, env={**os.environ, 'SCANOSS_API_KEY': 'K'}, cwd=tmp_copy)
    check('no license list: the run stops with a message, not a traceback',
          (p.returncode, 'spdx-licenses.json is missing (it is the SPDX license list)' in p.stderr, 'Traceback' in p.stderr), (1, True, False))

if failures:
    print('\n'.join(failures))
    print(f'{len(failures)} of {checks[0]} checks failed')
    sys.exit(1)
print(f'all {checks[0]} checks passed')
