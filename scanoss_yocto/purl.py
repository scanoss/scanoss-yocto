"""Package URLs: splitting them and comparing the names in them with recipe names."""

from __future__ import annotations

import re

from .model import Candidate


def split_purl(purl: str) -> tuple[str, str]:
    """'pkg:github/zeromq/libzmq@v4.3.5' -> ('pkg:github/zeromq/libzmq', 'v4.3.5')."""
    bare = purl.split('?')[0]
    m = re.match(r'^(.*?)(?:@([^/@]*))?$', bare)
    return (m[1].lower(), m[2] or '') if m else (bare.lower(), '')


def purl_type(purl: str) -> str:
    return purl.split(':', 1)[-1].split('/', 1)[0].lower()


def candidate_purl(c: Candidate) -> str:
    version = c.get('version') or ''
    return f'{c["purl"]}@{version}' if version and '@' not in c['purl'] else c['purl']


def plain_name(name: str) -> str:
    """A name in lower case, letters and digits only: json-c, json_c and JSON-C are one name."""
    return re.sub(r'[^a-z0-9]', '', name.lower())


def component_name(purl: str) -> str:
    """The plain name of a component: the last part of its PURL (pkg:github/json-c/json-c -> jsonc)."""
    return plain_name(split_purl(purl)[0].rsplit('/', 1)[-1])


def exact_name(purl: str, recipe_name: str) -> bool:
    """True when a component's name is the recipe's (plain_name)."""
    return component_name(purl) == plain_name(recipe_name)


def same_name(purl: str, recipe_name: str) -> bool:
    """True when a component's name and a recipe's name (plain_name) contain one another: tz and
    tzdata, util-linux and util-linux-libuuid. A collection that copies a project has a name of its own."""
    a, b = component_name(purl), plain_name(recipe_name)
    return bool(a and b) and (a in b or b in a)


def part_of(recipe_name: str, purl: str) -> str | None:
    """The project's name when a recipe builds one part of the component: its name is the
    component's plus a suffix that starts with a letter (util-linux-libuuid of util-linux), else
    None. The project's licenses are not the part's: libuuid is the BSD part of util-linux (GPL).
    A version suffix (glib-2.0, gtk+3) is the same project."""
    project = split_purl(purl)[0].rsplit('/', 1)[-1].lower()
    rest = recipe_name.lower()[len(project):]
    return project if recipe_name.lower().startswith(project) and re.match(r'-[a-z]', rest) else None
