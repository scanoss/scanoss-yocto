"""Which licenses add obligations the declared license does not cover."""

import re

from .expressions import families, license_ids_of

# Copyleft license families by strength. A license file is listed for review only when it adds a
# copyleft license at least as strong as the strongest one the recipe declares: that is what can
# change how the firmware may be shipped. Permissive variants (BSD-2 against BSD-3, X11 against MIT)
# and weaker licenses (LGPL in a GPL recipe) stay in the annotations.
COPYLEFT_STRONG = ('gpl-', 'agpl-', 'sspl-', 'osl-', 'eupl-')
COPYLEFT_WEAK = ('lgpl-', 'mpl-', 'epl-', 'cddl-', 'cpl-', 'ms-rl')


def copyleft(family):
    """2 for a strong copyleft family, 1 for a weak one, 0 for the others."""
    return 2 if family.startswith(COPYLEFT_STRONG) else 1 if family.startswith(COPYLEFT_WEAK) else 0


LICENSE_VERSION = re.compile(r'(?P<name>[A-Za-z]+(?:-[A-Za-z]+)*)-(?P<version>\d+(?:\.\d+)?)(?P<later>-or-later|\+)?(?:-only)?')


def license_version(lic):
    """A versioned license id as (name, version, or_later): 'GPL-2.0-or-later' -> ('gpl', (2, 0), True),
    'Apache-2.0' -> ('apache', (2, 0), False). None for an id without a version (MIT).
    A deprecated id with its exception in the name is read as its license
    (GPL-3.0-with-autoconf-exception as GPL-3.0)."""
    m = LICENSE_VERSION.fullmatch(re.sub(r'-with-[\w.-]+-exception$', '', lic.strip(), flags=re.IGNORECASE))
    if not m:
        return None
    return m['name'].lower(), tuple(int(x) for x in m['version'].split('.')), bool(m['later'])


def covered(lic, declared_ids):
    """True when a declared license already allows what a detected one asks: the same license in
    the same major version or a later one, or in an earlier one 'or later'. LGPL-3.0 covers GPL-3.0: it is
    written as additional permissions on GPL-3.0, so its releases ship the GPL-3.0 text too."""
    found = license_version(lic)
    if not found:
        return False
    name, version, _ = found
    for d in declared_ids:
        dv = license_version(d)
        if not dv:
            continue
        if dv[0] == name and (dv[1][0] >= version[0] or dv[2]):  # a new major version only is a new license
            return True
        if (name, version[0], dv[0], dv[1][0]) == ('gpl', 3, 'lgpl', 3):
            return True
    return False


def uncovered_copyleft(declared, lic):
    """True when license id lic is a copyleft at least as strong as the strongest declared one and
    the declared license does not cover it (covered())."""
    floor = max([copyleft(f) for f in families(declared)] + [1])
    return any(copyleft(f) >= floor and not covered(lic, license_ids_of(declared)) for f in families(lic))
