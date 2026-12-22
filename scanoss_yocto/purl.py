"""Package URLs: splitting them and comparing the names in them with recipe names."""

import re


def split_purl(purl):
    """'pkg:github/zeromq/libzmq@v4.3.5' -> ('pkg:github/zeromq/libzmq', 'v4.3.5')."""
    m = re.match(r'^(.*?)(?:@([^/@]*))?$', purl.split('?')[0])
    return m.group(1).lower(), (m.group(2) or '')


def purl_type(purl):
    return purl.split(':', 1)[-1].split('/', 1)[0].lower()


def candidate_purl(c):
    version = c.get('version') or ''
    return f'{c["purl"]}@{version}' if version and '@' not in c['purl'] else c['purl']


def plain_name(name):
    """A name in lower case, letters and digits only: json-c, json_c and JSON-C are one name."""
    return re.sub(r'[^a-z0-9]', '', name.lower())


def component_name(purl):
    """The plain name of a component: the last part of its PURL (pkg:github/json-c/json-c -> jsonc)."""
    return plain_name(split_purl(purl)[0].rsplit('/', 1)[-1])


def exact_name(purl, recipe_name):
    """True when a component's name is the recipe's (plain_name)."""
    return component_name(purl) == plain_name(recipe_name)


def same_name(purl, recipe_name):
    """True when a component's name and a recipe's name (plain_name) contain one another: tz and
    tzdata, util-linux and util-linux-libuuid. A collection that copies a project has a name of its own."""
    a, b = component_name(purl), plain_name(recipe_name)
    return bool(a and b) and (a in b or b in a)


def part_of(recipe_name, purl):
    """The project's name when a recipe builds one part of the component: its name is the
    component's plus a suffix that starts with a letter (util-linux-libuuid of util-linux), else
    None. The project's licenses are not the part's: libuuid is the BSD part of util-linux (GPL).
    A version suffix (glib-2.0, gtk+3) is the same project."""
    project = split_purl(purl)[0].rsplit('/', 1)[-1].lower()
    rest = recipe_name.lower()[len(project):]
    return project if recipe_name.lower().startswith(project) and re.match(r'-[a-z]', rest) else None
