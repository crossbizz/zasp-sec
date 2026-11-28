"""Extract published identifiers and headings from the public AI framework indexes."""
import json
import re
import xml.etree.ElementTree as ET


NIST_CORE = {
    'GOVERN': (7, 3, 2, 3, 2, 2),
    'MAP': (6, 3, 5, 2, 2),
    'MEASURE': (3, 13, 3, 3),
    'MANAGE': (4, 4, 2, 3),
}

# The July 2026 consolidated text adds these six articles to the 113 numbered
# articles in the original Official Journal publication.
EU_ARTICLES = {'2024-07-12': (), '2026-07-27': ('4a', '60a', '75a', '75b', '75c', '75d')}
XHTML = '{http://www.w3.org/1999/xhtml}'


def nist_core(source, edition):
    if edition != '1.0':
        raise ValueError('unreviewed NIST AI RMF edition')
    expected = {f'{function} {category}.{sub}'
                for function, categories in NIST_CORE.items()
                for category, size in enumerate(categories, 1)
                for sub in range(1, size + 1)}
    entries = []
    for row in json.loads(source):
        ident, title = row['title'], row['description']
        group, _, category = ident.partition(' ')
        if (ident not in expected or group != row['type'].upper()
                or row['category'] != f'{group}-{category.split(".")[0]}'
                or not isinstance(title, str) or not title.strip()):
            raise ValueError('invalid NIST AI RMF Core subcategory')
        entries.append(dict(id=ident, title=' '.join(title.split()), kind='subcategory'))
    if len(entries) != len(expected) or {row['id'] for row in entries} != expected:
        raise ValueError('incomplete or duplicate NIST AI RMF Core subcategories')
    return entries


def eu_articles(source, edition):
    if edition not in EU_ARTICLES:
        raise ValueError('unreviewed EU AI Act edition')
    expected = {str(i) for i in range(1, 114)} | set(EU_ARTICLES[edition])
    entries = []
    for article in ET.fromstring(source).iter(XHTML + 'div'):
        ident = re.fullmatch(r'art_([1-9][0-9]*[a-z]?)', article.get('id', ''))
        if not ident:
            continue
        number = ident.group(1)
        label = article.find(XHTML + 'p')
        heading = article.find(f'{XHTML}div[@id="art_{number}.tit_1"]/{XHTML}p')
        if (number not in expected or label is None or heading is None
                or ' '.join(''.join(label.itertext()).split()) != 'Article ' + number):
            raise ValueError('invalid EU AI Act article heading')
        title = ' '.join(''.join(heading.itertext()).split())
        # Both English XHTML publications append a stray quote to Article 1.
        if number == '1' and title in ("Subject matter'", 'Subject matter`'):
            title = 'Subject matter'
        if not title:
            raise ValueError('empty EU AI Act article heading')
        entries.append(dict(id='Article ' + number, title=title, kind='article'))
    if len(entries) != len(expected) or {row['id'][8:] for row in entries} != expected:
        raise ValueError('incomplete or duplicate EU AI Act articles')
    return entries
