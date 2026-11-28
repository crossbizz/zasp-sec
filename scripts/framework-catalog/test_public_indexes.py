import json
import unittest
import xml.etree.ElementTree as ET

from public_indexes import EU_ARTICLES, NIST_CORE, XHTML, eu_articles, nist_core


class PublicIndexTests(unittest.TestCase):
    def test_nist_indexes_only_core_outcomes_and_rejects_missing_outcomes(self):
        source = []
        for function, categories in NIST_CORE.items():
            for category, subjects in enumerate(categories, 1):
                for sub in range(1, subjects + 1):
                    source.append(dict(type=function.title(), category=f'{function}-{category}',
                                       title=f'{function} {category}.{sub}', description='Core outcome.',
                                       section_actions='Additional advisory material.'))
        rows = nist_core(json.dumps(source), '1.0')
        self.assertEqual(len(rows), 72)
        self.assertEqual(rows[0], dict(id='GOVERN 1.1', title='Core outcome.', kind='subcategory'))
        with self.assertRaisesRegex(ValueError, 'incomplete or duplicate'):
            nist_core(json.dumps(source[:-1] + [source[0]]), '1.0')

    def test_eu_keeps_interpolated_articles_and_ignores_non_article_text(self):
        document = ET.Element(XHTML + 'html')
        for number in [str(i) for i in range(1, 114)] + list(EU_ARTICLES['2026-07-27']):
            article = ET.SubElement(document, XHTML + 'div', id=f'art_{number}')
            ET.SubElement(article, XHTML + 'p').text = 'Article ' + number
            heading = ET.SubElement(article, XHTML + 'div', id=f'art_{number}.tit_1')
            ET.SubElement(heading, XHTML + 'p').text = f'Heading {number}'
            ET.SubElement(article, XHTML + 'p').text = 'Operative text'
        ET.SubElement(document, XHTML + 'div', id='anx_I').text = 'Annex content'
        rows = eu_articles(ET.tostring(document), '2026-07-27')
        self.assertEqual(len(rows), 119)
        self.assertEqual(rows[-1], dict(id='Article 75d', title='Heading 75d', kind='article'))
        with self.assertRaisesRegex(ValueError, 'invalid EU AI Act article'):
            eu_articles(ET.tostring(document), '2024-07-12')
        document.remove(document[0])
        with self.assertRaisesRegex(ValueError, 'incomplete or duplicate'):
            eu_articles(ET.tostring(document), '2026-07-27')
