"""Index 45 CFR Part 164, Subpart C from the GovInfo annual-edition XML."""
import re
import xml.etree.ElementTree as ET
from collections import Counter


EDITION = '2025-10-01'
SAFEGUARDS = {'164.308', '164.310', '164.312', '164.314', '164.316'}
SECTIONS = {f'164.{n}' for n in range(302, 319, 2)}
# The four required clauses under (b)(2) have no individual headings.
PLAN_SPECS = {
    'i': 'Safeguards for electronic protected health information',
    'ii': 'Security measures supporting separation of plan and sponsor',
    'iii': 'Security measures for agents receiving plan information',
    'iv': 'Reporting security incidents to the group health plan',
}


def paragraph_path(previous, prefix):
    # CFR subpart C uses (a), (1), (i), (A) in descending order.
    parts = re.findall(r'\(([a-zA-Z0-9]+)\)', prefix)
    first = parts[0]
    if first in ('a', 'b', 'c', 'd', 'e'):
        level = 0
    elif first.isdecimal():
        level = 1
    elif first.islower():
        level = 2
    else:
        level = 3
    if len(previous) < level:
        raise ValueError('HIPAA paragraph without its containing paragraph')
    return previous[:level] + parts


def standard_rows(section, number):
    rows = []
    path = []
    standard = None
    required_group = None
    for paragraph in section.findall('P'):
        text = ' '.join(''.join(paragraph.itertext()).split())
        prefix = re.match(r'^(?:\([a-zA-Z0-9]+\))+', text)
        if prefix is None:
            continue
        path = paragraph_path(path, prefix[0])
        citation = number + ''.join(f'({part})' for part in path)
        headings = [' '.join(''.join(e.itertext()).split()).rstrip('.')
                    for e in paragraph.findall('E')]
        heading = headings[0] if headings else ''
        if heading.startswith('Standard: ') or citation == '164.308(b)(1)':
            # Appendix A also lists 164.308(b)(1) as a standard.
            standard = citation
            required_group = None
            rows.append(dict(id=citation, title=heading.removeprefix('Standard: '),
                             kind='standard', parent=number))
            continue
        if heading == 'Implementation specifications (Required)':
            required_group = citation
            if len(headings) > 1:
                # 164.314(a)(2) puts its first child on the same printed line.
                if citation != '164.314(a)(2)' or '—(i)' not in text:
                    raise ValueError('unexpected inline HIPAA implementation specification')
                path.append('i')
                citation += '(i)'
                heading = headings[1]
            else:
                continue
        if required_group and citation.startswith(required_group) and len(path) == 3:
            if required_group == '164.314(b)(2)':
                heading = PLAN_SPECS[path[-1]]
            heading += ' (Required)'
        if not heading.endswith(('(Required)', '(Addressable)')):
            continue
        if not standard:
            raise ValueError('HIPAA implementation specification without its standard')
        title = re.sub(r'^Implementation specifications?: ', '', heading)
        rows.append(dict(id=citation, title=title, kind='implementation_specification',
                         parent=standard))
    return rows


def hipaa_security_rule(source, edition):
    doc = ET.fromstring(source)
    if (edition != EDITION or doc.findtext('FDSYS/DATE') != edition
            or doc.findtext('FDSYS/CFRTITLE') != '45'
            or doc.findtext('FDSYS/TITLE') != 'Security Standards for the Protection of Electronic Protected Health Information'):
        raise ValueError('unreviewed HIPAA Security Rule edition or subpart')
    rows = []
    for section in doc.findall('.//SUBPART/SECTION'):
        number = (section.findtext('SECTNO') or '').strip('§ \u2009')
        if number not in SECTIONS:
            raise ValueError('unexpected HIPAA Security Rule section')
        rows.append(dict(id=number, title=section.findtext('SUBJECT').rstrip('.'), kind='section'))
        if number in SAFEGUARDS:
            rows.extend(standard_rows(section, number))

    counts = Counter(row['kind'] for row in rows)
    required = sum(row['title'].endswith('(Required)') for row in rows)
    addressable = sum(row['title'].endswith('(Addressable)') for row in rows)
    if (counts != {'section': 9, 'standard': 22, 'implementation_specification': 46}
            or len({row['id'] for row in rows}) != len(rows) or (required, addressable) != (24, 22)):
        raise ValueError('incomplete or duplicate HIPAA Security Rule index')
    return rows
