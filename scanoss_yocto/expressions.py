"""SPDX 2.2 license expressions: validating them, and writing Yocto and SCANOSS licenses as valid ones."""

import json
import os
import re
import sys

# License ids Yocto still writes that SPDX has replaced, and their current form
DEPRECATED_LICENSES = {
    'GPL-2.0-with-GCC-exception': 'GPL-2.0-only WITH GCC-exception-2.0',
    'GPL-3.0-with-GCC-exception': 'GPL-3.0-only WITH GCC-exception-3.1',
    'GPL-2.0-with-autoconf-exception': 'GPL-2.0-only WITH Autoconf-exception-2.0',
    'GPL-3.0-with-autoconf-exception': 'GPL-3.0-only WITH Autoconf-exception-3.0',
    'GPL-2.0-with-classpath-exception': 'GPL-2.0-only WITH Classpath-exception-2.0',
    'GPL-2.0-with-font-exception': 'GPL-2.0-only WITH Font-exception-2.0',
}
NO_LICENSE = {'NONE', 'NOASSERTION', 'CLOSED'}  # declared values that mean "nothing to confirm"
OPERATORS = ('AND', 'OR', 'WITH')


def load_license_ids():
    """The SPDX license and exception ids, from spdx-licenses.json next to this file."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'spdx-licenses.json')
    if not os.path.exists(path):
        sys.exit(f'{path} is missing (it is the SPDX license list): copy the whole scanoss_yocto directory')
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    return ({lic['licenseId'] for lic in data.get('licenses', [])},
            {e['licenseExceptionId'] for e in data.get('exceptions', [])})  # fmt: skip


LICENSE_IDS, EXCEPTION_IDS = load_license_ids()


def tokenize(expression):
    return re.findall(r'\(|\)|[^\s()]+', expression)


def is_license_id(token):
    """A license id valid in an SPDX 2.2 expression (not an exception, not an operator)."""
    if token.startswith('LicenseRef-'):
        return re.fullmatch(r'LicenseRef-[A-Za-z0-9.-]+', token) is not None
    return token in LICENSE_IDS or (token.endswith('+') and token[:-1] in LICENSE_IDS)


def valid_expression(expression):
    """True for a valid SPDX 2.2 license expression: known ids or LicenseRefs joined by AND / OR,
    balanced parentheses, exception ids only right after WITH. NONE and NOASSERTION only alone."""
    if expression in ('NONE', 'NOASSERTION'):
        return True
    tokens, pos = tokenize(expression), 0

    def term():
        nonlocal pos
        if pos >= len(tokens):
            return False
        if tokens[pos] == '(':
            pos += 1
            if not compound() or pos >= len(tokens) or tokens[pos] != ')':
                return False
            pos += 1
            return True
        if not is_license_id(tokens[pos]):
            return False
        pos += 1
        if pos < len(tokens) and tokens[pos] == 'WITH':
            if pos + 1 >= len(tokens) or tokens[pos + 1] not in EXCEPTION_IDS:
                return False
            pos += 2
        return True

    def compound():
        nonlocal pos
        if not term():
            return False
        while pos < len(tokens) and tokens[pos] in ('AND', 'OR'):
            pos += 1
            if not term():
                return False
        return True

    return bool(tokens) and compound() and pos == len(tokens)


def define_ref(ref, name, text, extracted):
    """Register a LicenseRef for hasExtractedLicensingInfos (an existing definition is kept)."""
    extracted.setdefault(ref, {'licenseId': ref, 'extractedText': text, 'name': name})
    return ref


def scanoss_ref(raw, extracted):
    ref = 'LicenseRef-scanoss-' + re.sub(r'[^A-Za-z0-9.-]', '-', raw)
    return define_ref(ref, raw, f'{raw} (as identified by SCANOSS)', extracted)


def declared_expression(raw, extracted):
    """A license as Yocto declares it -> valid SPDX 2.2. Deprecated ids take their current form;
    ids that are not SPDX ids, and exceptions used outside WITH, become LicenseRef-<id>. If the
    result is still not a valid expression, the whole string becomes one LicenseRef."""
    # Yocto package documents point at the recipe document for custom licenses; here all is one document
    raw = re.sub(r'DocumentRef-[A-Za-z0-9.-]+:', '', (raw or '').strip())
    for old, new in DEPRECATED_LICENSES.items():
        raw = re.sub(rf'(?<![\w.+-]){re.escape(old)}(?![\w.+-])', f'({new})', raw)
    if raw == 'CLOSED':
        return 'NONE'
    if raw in ('', 'NONE', 'NOASSERTION'):
        return raw or 'NOASSERTION'
    out = []
    for tok in tokenize(raw):
        after_with = bool(out) and out[-1] == 'WITH'
        if tok in ('(', ')', *OPERATORS) or is_license_id(tok) or (after_with and tok in EXCEPTION_IDS):
            out.append(tok)
            continue
        ref = 'LicenseRef-' + re.sub(r'[^A-Za-z0-9.-]', '-', re.sub(r'^LicenseRef-', '', tok))
        define_ref(ref, tok, f'{tok}: license named in the Yocto recipe metadata, not an SPDX license id', extracted)
        if after_with:  # X WITH <not an exception> -> X AND LicenseRef-<it>
            out[-1] = 'AND'
        out.append(ref)
    expression = ' '.join(out).replace('( ', '(').replace(' )', ')')
    if valid_expression(expression):
        return expression
    ref = 'LicenseRef-' + re.sub(r'[^A-Za-z0-9.-]+', '-', raw).strip('-')
    return define_ref(ref, raw, f'{raw}: license expression from the Yocto recipe metadata', extracted)


def normalize_id(raw, extracted):
    """One license string from SCANOSS -> a valid SPDX term, written as SCANOSS returns it
    (GPL-2.0 stays GPL-2.0). Anything that is not a valid id or expression becomes a LicenseRef."""
    raw = raw.strip()
    if raw in DEPRECATED_LICENSES:
        return f'({DEPRECATED_LICENSES[raw]})'
    if raw in LICENSE_IDS:
        return raw
    if is_license_id(raw):  # a well-formed LicenseRef: keep it, and make sure it is defined
        return define_ref(raw, raw[len('LicenseRef-') :], f'{raw} (as identified by SCANOSS)', extracted)
    if len(tokenize(raw)) > 1 and valid_expression(raw):  # a whole expression returned as one id
        return f'({raw})'
    return scanoss_ref(raw, extracted)


def license_terms(ids, extracted):
    """License strings from SCANOSS -> sorted valid SPDX terms (see normalize_id)."""
    return sorted({normalize_id(i, extracted) for i in ids if i and i not in ('NOASSERTION', 'NONE')})


def license_expression(terms, declared):
    """Terms -> one SPDX expression. When every term already appears in the declared expression,
    that expression is kept (so 'Apache-2.0 OR BSD-3-Clause' stays a choice, not an AND)."""
    if not terms:
        return 'NOASSERTION'
    declared_terms = set(re.findall(r'[A-Za-z0-9.+-]+', declared)) - set(OPERATORS)
    if declared != 'NOASSERTION' and all(t.strip('()') in declared_terms for t in terms):
        return declared
    return ' AND '.join(terms)


def license_ids_of(expression):
    """The license ids in an expression: operators, parentheses and WITH exceptions left out."""
    tokens = tokenize(expression)
    return [t for i, t in enumerate(tokens) if t not in ('(', ')', *OPERATORS) and not (i and tokens[i - 1] == 'WITH')]


def families(expression):
    """The license families in an expression: GPL-2.0, GPL-2.0-only, GPL-2.0-or-later and GPL-2.0+
    are all 'gpl-2.0'. Operators and WITH exceptions are left out."""
    out, tokens = set(), tokenize(expression)
    for i, tok in enumerate(tokens):
        if tok not in ('(', ')', *OPERATORS) and not (i and tokens[i - 1] == 'WITH'):
            out.add(re.sub(r'(-only|-or-later|\+)$', '', tok.strip().lower()))
    return out
