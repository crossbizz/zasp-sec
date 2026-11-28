import json
import unittest

from catalog import attack, build_release, changes, CATALOG, LOCKS


class ReleaseTests(unittest.TestCase):
    def test_locked_provenance_and_bad_input(self):
        locks = json.loads(LOCKS.read_text())
        self.assertCountEqual(
            (f"{lock['framework']}-{lock['edition']}.json" for lock in locks),
            (path.name for path in CATALOG.glob('*.json')),
        )
        for lock in locks:
            data = json.loads((CATALOG / f"{lock['framework']}-{lock['edition']}.json").read_text())
            self.assertEqual({k: data[k] for k in lock}, lock)
            with self.assertRaisesRegex(ValueError, 'source bytes'):
                build_release(lock, b'substituted contents')

    def test_stix_domain_and_active_subtechnique_parent(self):
        framework = 'mitre_attack_mobile'
        def technique(ident, parent=False):
            return dict(id='attack-pattern--' + ident, name=ident, type='attack-pattern',
                        x_mitre_domains=['mobile-attack'], x_mitre_is_subtechnique=parent,
                        external_references=[dict(source_name='mitre-attack', external_id=ident)])
        root, child = technique('T1000'), technique('T1000.001', True)
        collection = dict(type='x-mitre-collection', name='Mobile ATT&CK', x_mitre_version='20.1')
        relation = dict(type='relationship', relationship_type='subtechnique-of',
                        source_ref=child['id'], target_ref=root['id'])
        bundle = dict(type='bundle', objects=[collection, root, child, relation,
                                              dict(technique('T1001'), revoked=True),
                                              dict(technique('T1002'), x_mitre_deprecated=True)])
        data = json.dumps(bundle)
        rows = attack(data, framework, '20.1')
        self.assertEqual([row['id'] for row in rows], ['T1000', 'T1000.001'])
        self.assertEqual(rows[1]['parent'], 'T1000')
        with self.assertRaisesRegex(ValueError, 'domain or collection version'):
            attack(data, 'mitre_attack_ics', '20.1')
        with self.assertRaisesRegex(ValueError, 'domain or collection version'):
            attack(data, framework, '19.1')
        relation['target_ref'] = 'unknown'
        with self.assertRaisesRegex(ValueError, 'parent'):
            attack(json.dumps(bundle), framework, '20.1')

    def test_cross_edition_preserves_semantic_review(self):
        old, new = (json.loads((CATALOG / f'owasp_llm_top10-{year}.json').read_text()) for year in ['2025', '2026'])
        diff = changes(old, new)
        self.assertEqual([x['id'] for x in diff], [f'LLM{n:02d}' for n in range(3, 11)])
        self.assertTrue(all(x['change'] == 'reassignment_review' for x in diff))

    def test_stable_identity_distinguishes_removed_renamed_and_reassigned(self):
        def snapshot(rows):
            return {'framework': 'mitre_atlas', 'entries': rows}
        before = [dict(id=c, title=c, identity=c) for c in 'abcd']
        after = [dict(id='a', title='A', identity='a'), dict(id='b', title='B', identity='new'),
                 dict(id='d', title='d', identity='d', status='retired')]
        delta = changes(snapshot(before), snapshot(after))
        self.assertEqual([x['change'] for x in delta], ['renamed', 'reassigned', 'removed', 'removed'])
