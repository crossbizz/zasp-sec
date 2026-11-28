import base64
import json
import hashlib
from io import BytesIO
import unittest
from catalog import LOCKS
from unittest.mock import Mock, patch
from watch import PUBLICATION_LIMIT, Upstream, review, scan, release_parts

SAME='a'*40
NEW='b'*40
class FakeGitHub:
    def __init__(self,items):
        self.items=items
    def get(self,repo,path):
        return self.items[path]
    def publication_digest(self,url):
        return self.items[url]

def file(sha, data=b''):
    return {'type':'file','sha':sha,'encoding':'base64','size':len(data),'content':base64.b64encode(data).decode()}

class UpstreamReviewTests(unittest.TestCase):
    def setUp(self):
        self.locks=json.loads(LOCKS.read_text())
    def test_enterprise_release_bundles_are_checked_by_blob_and_edition(self):
        def lock(edition, commit):
            path = f'enterprise-attack/enterprise-attack-{edition}.json'
            url = f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{commit}/{path}'
            return {'framework':'mitre_attack_enterprise', 'edition':edition, 'source_url':url,
                    'source_digest':'sha256:'+'a'*64}

        previous = lock('19.1', SAME)
        current = lock('20.1', NEW)
        latest_commit = 'c'*40
        new_path = 'enterprise-attack/enterprise-attack-20.2.json'
        large_bundle = {'type':'file', 'sha':latest_commit, 'size':60000000, 'encoding':'none', 'content':''}
        metadata = {'/tags?per_page=100':[{'name':'v20.2', 'commit':{'sha':latest_commit}}],
                    '/contents/'+new_path+'?ref='+latest_commit:large_bundle}
        for row in (previous, current):
            repo, pin, path = release_parts(row)
            self.assertEqual(repo, 'mitre-attack/attack-stix-data')
            metadata['/contents/'+path+'?ref='+pin] = file(pin)
            metadata['/contents/'+path+'?ref=master'] = file(pin)
            metadata['/git/ref/tags/v'+row['edition']] = {'object':{'type':'commit','sha':pin}}

        rows = scan([previous, current], FakeGitHub(metadata))
        self.assertEqual([r['status'] for r in rows], ['unchanged', 'review_required'])
        self.assertEqual(len(rows[1]['changes']), 1)
        change = rows[1]['changes'][0]
        self.assertEqual(change['change'], 'upstream_edition_available')
        self.assertEqual(change['edition'], '20.2')
        self.assertEqual(change['path'], new_path)
        self.assertEqual(change['candidate_blob'], latest_commit)
        self.assertNotIn('content', change)

        # A supported historical edition can be corrected or withdrawn upstream.
        # Report its old tag and blob even when a newer edition is already locked.
        _, _, old_path = release_parts(previous)
        metadata['/git/ref/tags/v19.1'] = {'object':{'type':'tag','sha':latest_commit}}
        metadata['/git/tags/'+latest_commit] = {'object':{'type':'commit','sha':NEW}}
        metadata['/contents/'+old_path+'?ref=master'] = file(NEW)
        events = scan([current, previous], FakeGitHub(metadata))[1]['changes']
        self.assertEqual([event['change'] for event in events], ['pinned_path_changed', 'pinned_tag_moved'])
        self.assertEqual((events[0]['previous_blob'], events[0]['current_blob']), (SAME, NEW))

    def test_mobile_and_ics_watch_their_own_bundle(self):
        for domain in ('mobile', 'ics'):
            with self.subTest(domain=domain):
                path = f'{domain}-attack/{domain}-attack-20.1.json'
                candidate = f'{domain}-attack/{domain}-attack-21.0.json'
                lock = {'framework':'mitre_attack_'+domain, 'edition':'20.1',
                        'source_url': f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{SAME}/{path}',
                        'source_digest':'sha256:'+'f'*64}
                metadata = {'/tags?per_page=100':[{'name':'v21.0','commit':{'sha':NEW}}],
                            '/git/ref/tags/v20.1':{'object':{'type':'commit','sha':SAME}},
                            '/contents/'+path+'?ref='+SAME:file(SAME),
                            '/contents/'+path+'?ref=master':file(SAME),
                            '/contents/'+candidate+'?ref='+NEW:file(NEW)}
                events = review(lock, FakeGitHub(metadata))['changes']
                self.assertEqual([e['path'] for e in events], [candidate])

    def test_owasp_draft_directories_do_not_claim_publication(self):
        lock=next(x for x in self.locks if x['framework']=='owasp_agentic_top10')
        repo,pin,p=release_parts(lock)
        endpoint='/contents/corpus/agentic-top10?ref=main'
        items={'/contents/'+p+'?ref='+pin:file(SAME),'/contents/'+p+'?ref=main':file(SAME),endpoint:[{'type':'dir','name':'2028-draft'}]}
        self.assertEqual(review(lock,FakeGitHub(items))['status'],'unchanged')
        items[endpoint].append({'type':'dir','name':'2027-final'})
        items['/contents/'+p+'?ref=main']=None
        self.assertEqual([e['change'] for e in review(lock,FakeGitHub(items))['changes']],['pinned_path_removed','final_edition_directory_added'])
    def test_fixed_publication_changes_and_unavailability(self):
        url = 'https://airc.nist.gov/docs/playbook.json'
        digest = 'sha256:'+'a'*64
        lock = {'framework':'nist_ai_rmf_1_0', 'edition':'1.0',
                'source_url':url, 'source_digest':digest}
        row = review(lock, FakeGitHub({url:digest}))
        self.assertEqual((row['status'],row['check_scope']), ('unchanged','pinned_document_bytes'))
        changed = 'sha256:'+'b'*64
        row = review(lock, FakeGitHub({url:changed}))
        self.assertEqual(row['status'],'review_required')
        self.assertEqual(row['changes'],[{'change':'pinned_document_changed', 'current_sha256':changed}])
        self.assertEqual(scan([lock], FakeGitHub({}))[0]['status'], 'unavailable')

    def test_publication_fetch_is_bounded_and_unauthenticated(self):
        url = 'https://airc.nist.gov/docs/playbook.json'
        api = Upstream()
        api.opener = Mock()
        api.opener.open.return_value = BytesIO(b'bytes')
        with patch.dict('os.environ', {'GITHUB_TOKEN':'sensitive'}):
            self.assertEqual(api.publication_digest(url), 'sha256:'+hashlib.sha256(b'bytes').hexdigest())
        request = api.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, url)
        self.assertIsNone(request.get_header('Authorization'))
        for content in [b'', b'x' * (PUBLICATION_LIMIT + 1)]:
            with self.subTest(length=len(content)):
                api.opener.open.return_value = BytesIO(content)
                with self.assertRaises(ValueError):
                    api.publication_digest(url)
        with self.assertRaises(ValueError):
            api.publication_digest(url+'?other=source')

    def test_lost_access_is_explicit_and_never_rewrites_locks(self):
        before=LOCKS.read_bytes()
        self.assertTrue(all(x['status']=='unavailable' for x in scan(self.locks,FakeGitHub({}))))
        self.assertEqual(LOCKS.read_bytes(),before)
