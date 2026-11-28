"""Review public upstream reference changes without changing release locks or mapping decisions."""
import base64
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from catalog import CATALOG, LOCKS, changes

ALLOWED = {
    'mitre-atlas/atlas-data', 'mitre-attack/attack-stix-data',
    'GenAI-Security-Project/GenAI-LLM-Top10', 'GenAI-Security-Project/GenAI-Security-Corpus',
    'OWASP/www-project-top-10-for-large-language-model-applications',
}
ATTACK_DOMAINS = {
    'mitre_attack_enterprise': 'enterprise-attack',
    'mitre_attack_mobile': 'mobile-attack',
    'mitre_attack_ics': 'ics-attack',
}
PUBLICATION_URLS = {
    'https://www.govinfo.gov/content/pkg/CFR-2025-title45-vol2/xml/CFR-2025-title45-vol2-part164-subpartC.xml',
    'https://airc.nist.gov/docs/playbook.json',
    'https://publications.europa.eu/resource/cellar/dc8116a1-3fe6-11ef-865a-01aa75ed71a1.0006.03/DOC_1',
    'https://publications.europa.eu/resource/cellar/b1730fb2-8f1c-11f1-9262-01aa75ed71a1.0001.03/DOC_1',
}
PUBLICATION_LIMIT = 4 * 1024 * 1024
BLOB = re.compile(r'[0-9a-f]{40}')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Upstream:
    def __init__(self):
        self.opener = build_opener(NoRedirect)
        self.cache = {}

    def publication_digest(self, url):
        if url not in PUBLICATION_URLS:
            raise ValueError('unapproved publication URL')
        request = Request(url, headers={'User-Agent': 'zasp-framework-watch'})
        with self.opener.open(request, timeout=15) as response:
            raw = response.read(PUBLICATION_LIMIT + 1)
            if not raw or len(raw) > PUBLICATION_LIMIT:
                raise ValueError('invalid publication size')
        return 'sha256:' + hashlib.sha256(raw).hexdigest()

    def get(self, repo, endpoint):
        if repo not in ALLOWED or not endpoint.startswith('/'):
            raise ValueError('unapproved upstream repository')
        key = repo, endpoint
        if key in self.cache:
            return self.cache[key]
        headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'zasp-framework-watch'}
        if token := os.environ.get('GITHUB_TOKEN'):
            headers['Authorization'] = 'Bearer ' + token
        request = Request('https://api.github.com/repos/' + repo + endpoint, headers=headers)
        try:
            with self.opener.open(request, timeout=12) as response:
                raw = response.read(524289)
                if len(raw) > 524288:
                    raise ValueError('upstream metadata too large')
                result = json.loads(raw)
        except HTTPError as e:
            if e.code != 404:
                raise
            result = None
        self.cache[key] = result
        return result


def contents(api, repo, path, ref):
    return api.get(repo, '/contents/' + quote(path, safe='/') + '?ref=' + quote(ref, safe=''))


def blob(item):
    if item is None:
        return None
    if not isinstance(item, dict) or item.get('type') != 'file' or not BLOB.fullmatch(item.get('sha', '')):
        raise ValueError('unrecognized metadata for a locked file')
    return item['sha']


def release_parts(lock):
    match = re.fullmatch(r'https://raw\.githubusercontent\.com/([^/]+/[^/]+)/([a-f0-9]{40})/(.+)', lock['source_url'])
    if not match or match[1] not in ALLOWED:
        raise ValueError('unknown pinned repository')
    return match.groups()


def release_tags(api, repo, pattern, edition):
    tags = api.get(repo, '/tags?per_page=100')
    if not isinstance(tags, list) or len(tags) > 100:
        raise ValueError('unavailable release tags')
    valid = [t for t in tags if re.fullmatch(pattern, t['name'])]
    if not valid:
        raise ValueError('no recognized upstream release')
    def version(tag):
        return tuple(map(int, tag.removeprefix('v').split('.')))
    newest = max(valid, key=lambda t: version(t['name']))
    ref = api.get(repo, '/git/ref/tags/' + quote('v' + edition, safe=''))
    obj = ref.get('object') if ref else None
    if obj and obj['type'] == 'tag' and BLOB.fullmatch(obj['sha']):
        obj = api.get(repo, '/git/tags/' + obj['sha'])['object']
    if obj and (obj['type'] != 'commit' or not BLOB.fullmatch(obj['sha'])):
        raise ValueError('unrecognized pinned tag')
    pinned_target = obj['sha'] if obj else None
    remote = newest['commit']['sha']
    if not BLOB.fullmatch(remote):
        raise ValueError('unrecognized release commit')
    candidate = (newest['name'].removeprefix('v'), remote) if version(newest['name']) > version(edition) else None
    return pinned_target, candidate


def metadata_subset(item, max_bytes=65536):
    if not isinstance(item, dict) or item.get('type') != 'file' or item.get('encoding') != 'base64' or not 0 < item.get('size', 0) <= max_bytes:
        raise ValueError('unsupported upstream index metadata')
    data = base64.b64decode(''.join(item['content'].split()), validate=True)
    if len(data) != item['size']:
        raise ValueError('incorrect index length')
    return data


def review(lock, api, *, report_new_edition=True):
    if lock['source_url'] in PUBLICATION_URLS:
        current = api.publication_digest(lock['source_url'])
        events = [] if current == lock['source_digest'] else [
            {'change': 'pinned_document_changed', 'current_sha256': current}
        ]
        return {'framework': lock['framework'], 'edition': lock['edition'],
                'pinned_source': lock['source_url'], 'locked_sha256': lock['source_digest'],
                'check_scope': 'pinned_document_bytes', 'changes': events,
                'status': 'review_required' if events else 'unchanged'}

    repo, pinned, path = release_parts(lock)
    frame, edition = lock['framework'], lock['edition']
    default = 'master' if repo == 'mitre-attack/attack-stix-data' else 'main'
    # Query metadata rather than downloading published PDFs or large corpora.
    pinned_blob = blob(contents(api, repo, path, pinned))
    if not pinned_blob:
        raise ValueError('pinned source no longer accessible')
    active_item = contents(api, repo, path, default)
    active_blob = blob(active_item)
    result = {'framework':frame, 'edition':edition, 'pinned_source':lock['source_url'],
              'locked_sha256':lock['source_digest'], 'pinned_blob':pinned_blob, 'changes':[]}
    events = result['changes']
    if active_blob != pinned_blob:
        events.append({'change':'pinned_path_changed' if active_blob else 'pinned_path_removed',
                       'path':path, 'previous_blob':pinned_blob, 'current_blob':active_blob})
    if frame == 'mitre_atlas' or frame in ATTACK_DOMAINS:
        atlas = frame == 'mitre_atlas'
        pattern = r'v20\d\d\.\d\d' if atlas else r'v\d+\.\d+'
        target, latest = release_tags(api, repo, pattern, edition)
        if target != pinned:
            events.append({'change':'pinned_tag_moved' if target else 'pinned_tag_removed',
                           'tag':'v'+edition,'locked_commit':pinned,'current_commit':target})
        if latest and report_new_edition:
            candidate, commit = latest
            candidate_path = (path.replace('ATLAS-' + edition, 'ATLAS-' + candidate) if atlas
                              else f'{ATTACK_DOMAINS[frame]}/{ATTACK_DOMAINS[frame]}-{candidate}.json')
            candidate_blob = blob(contents(api, repo, candidate_path, commit))
            # These published bundles exceed the GitHub Contents inline limit.
            # The importer verifies their full contents after release review.
            events.append({'change':'upstream_edition_available','edition':candidate,
                           'release':'https://github.com/'+repo+'/tree/'+commit,
                           'path':candidate_path,'candidate_blob':candidate_blob,
                           'control_review':'Compare the full published inventories for added, retired, or reassigned IDs.'})
    elif frame == 'owasp_agentic_top10':
        directory = 'corpus/agentic-top10'
        items = contents(api,repo,directory,default)
        if not isinstance(items,list):
            raise ValueError('missing Agentic publication directory')
        for row in items:
            match = re.fullmatch(r'(20\d\d)-final',row['name'])
            if row['type']=='dir' and match and match[1]>edition:
                events.append({'change':'final_edition_directory_added','edition':match[1],
                               'source':'https://github.com/'+repo+'/tree/'+default+'/'+directory+'/'+row['name']})
    elif edition == '2026':
        roots = contents(api,repo,'',default)
        if not isinstance(roots,list):
            raise ValueError('missing LLM publication directory')
        for row in roots:
            year=row['name']
            if row['type']!='dir' or not re.fullmatch(r'20\d\d',year) or year <= edition:
                continue
            event={'change':'edition_directory_added','edition':year,
                   'source':'https://github.com/'+repo+'/tree/'+default+'/'+year}
            # A working directory may precede publication. Only public index
            # headings are compared and a human must confirm publication.
            item=contents(api,repo,year+'/README.md',default)
            if item:
                text=metadata_subset(item).decode()
                headings=re.findall(r'^\| (LLM\d\d):'+year+r' ([^|\r\n]{1,128}?) \| ',text,re.M)
                if [ident for ident,_ in headings]==[f'LLM{i:02d}' for i in range(1,11)]:
                    previous=json.loads((CATALOG/f'{frame}-{edition}.json').read_text())
                    event['control_changes']=changes(previous,{'framework':frame,'entries':[{'id':ident,'title':title,'kind':'risk'} for ident,title in headings]})
            events.append(event)
    result['status']='review_required' if events else 'unchanged'
    return result


def scan(locks,api):
    latest_mitre = {}
    for lock in locks:
        if lock['framework'] == 'mitre_atlas' or lock['framework'] in ATTACK_DOMAINS:
            version = tuple(map(int, lock['edition'].split('.')))
            frame = lock['framework']
            latest_mitre[frame] = max(latest_mitre.get(frame, ()), version)
    rows=[]
    for lock in locks:
        try:
            latest = latest_mitre.get(lock['framework'])
            report_new = latest is None or tuple(map(int, lock['edition'].split('.'))) == latest
            rows.append(review(lock, api, report_new_edition=report_new))
        except (ValueError, TypeError, KeyError, OSError) as err:
            rows.append({'framework':lock['framework'],'edition':lock['edition'],'status':'unavailable',
                         'changes':[], 'reason':type(err).__name__,'pinned_source':lock['source_url']})
    return rows


def main(directory):
    rows=scan(json.loads(LOCKS.read_text()),Upstream())
    directory.mkdir(parents=True,exist_ok=True)
    stamp=dt.datetime.now(dt.timezone.utc).isoformat()
    with (directory/'framework-review.json').open('x') as out:
        json.dump({'schema':'framework-upstream-review.v1','observed_at':stamp,'reviews':rows},out,indent=2)
        out.write('\n')
    lines=['# Framework reference review','',f'Checked at {stamp}. The reviewed catalog remains pinned.','',
           '| Framework | Pinned edition | Result | Changes |','|---|---|---|---|']
    for row in rows:
        status = row['status']
        if row['pinned_source'] in PUBLICATION_URLS:
            status += ' (pinned document only)'
        lines.append(f"| {row['framework']} | {row['edition']} | {status} | {len(row['changes'])} |")
        for change in row['changes']:
            edition=change.get('edition',row['edition'])
            lines.append(f"| | {edition} | {change['change']} | See the upstream paths and identifiers in the JSON artifact. |")
    with (directory/'summary.md').open('x') as out:
        out.write('\n'.join(lines)+'\n')
    return int(any(r['status']=='unavailable' for r in rows))


if __name__=='__main__':
    if len(sys.argv)!=2:
        sys.exit('Usage: watch.py NEW_OUTPUT_DIR')
    sys.exit(main(Path(sys.argv[1])))
