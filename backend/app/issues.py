"""Conservative issue correlation. Original observations are never discarded."""
import hashlib
import json
import re
from copy import deepcopy
from datetime import datetime, timezone

RANK={'unknown':-1,'info':0,'low':1,'medium':2,'high':3,'critical':4}
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()[:24]

def scope(f):
    if f.get('category')!='dependency':return None
    ecosystem=(f.get('ecosystem') or '').lower()
    ecosystem={'python':'pypi','pip':'pypi','node-pkg':'npm'}.get(ecosystem,ecosystem)
    package=f.get('affected_component');version=f.get('installed_version');path=f.get('file_path')
    if not all([ecosystem,package,version,path]):return None
    if ecosystem=='pypi':package=re.sub(r'[-_.]+','-',package).lower()
    return [ecosystem,package,version,path.replace('\\','/')]

def aliases(f):return {str(a).upper() for a in [*(f.get('aliases') or []),f.get('vulnerability_id')] if a}

def issue_keys(f):
    sc=scope(f);advisories=aliases(f)
    if sc and advisories:return {digest(['dependency',sc,a]) for a in advisories}
    # No cross-scanner heuristics for SAST, secrets, unknown ecosystems or versions.
    return {digest([f.get('scanner'),f.get('category'),f.get('rule_id'),f.get('file_path'),f.get('affected_component'),f.get('installed_version'),f.get('scanner_fingerprint') or f.get('line_start'),f.get('vulnerability_id')])}

def aggregate(observations):
    groups={};owners={};serial=0
    for observation in observations:
        f=deepcopy(observation);keys=issue_keys(f)
        matches=sorted({owners[k] for k in keys if k in owners})
        if not matches:
            serial+=1;target_id=serial;groups[target_id]={'keys':set(),'items':[]}
        else:target_id=matches[0]
        target=groups[target_id];target['keys']|=keys;target['items'].append(f)
        for other_id in matches[1:]:
            other=groups.pop(other_id);target['keys']|=other['keys'];target['items']+=other['items']
        for key in target['keys']:owners[key]=target_id
    result=[]
    for g in groups.values():
        items=sorted(g['items'],key=lambda f:(-RANK.get(f['severity'],-1),f['scanner'],f['id']))
        f=deepcopy(items[0]);f['id']=min(g['keys']);f['issue_id']=f['id'];f['identity_keys']=sorted(g['keys'])
        f['observation_ids']=sorted({v for i in items for v in [i['id'],i.get('legacy_observation_id')] if v})
        f['scanners']=sorted({i['scanner'] for i in items});f['scanner']=' + '.join(f['scanners'])
        f['aliases']=sorted(set().union(*(aliases(i) for i in items)))
        f['cwes']=sorted({c for i in items for c in i.get('cwes',[])})
        f['cvss']=list({json.dumps(v,sort_keys=True):v for i in items for v in i.get('cvss',[])}.values())
        f['references']=sorted({r for i in items for r in i.get('references',[])})
        f['priority']=max(i.get('priority',0) for i in items)
        f['needs_triage']=any(i.get('needs_triage',i['severity']=='unknown') for i in items)
        f['severity_conflict']=len({i['severity'] for i in items if i['severity']!='unknown'})>1
        f['sources']=items
        f['first_seen']=min(i['first_seen'] for i in items);f['last_seen']=max(i['last_seen'] for i in items)
        result.append(f)
    return sorted(result,key=lambda f:(-f['priority'],f['id']))

def present(scan,reviews=()):
    result=deepcopy(scan);raw=result.pop('observations',result.get('findings',[]))
    result['observations']=raw;result['findings']=aggregate(raw)
    review_map={r['id']:r for r in reviews}
    for f in result['findings']:
        keys={f['id'],*f['identity_keys'],*f['observation_ids']}
        relevant=[review_map[scan['project_id']+':'+k] for k in keys if scan['project_id']+':'+k in review_map]
        exact=review_map.get(scan['project_id']+':'+f['id'])
        relevant=sorted(relevant,key=lambda r:r.get('updated_at',''),reverse=True)
        if exact:f['status']=exact['status'];f['review']=exact
        elif len({r['status'] for r in relevant})==1 and relevant:f['status']=relevant[0]['status'];f['review']=relevant[0]
        elif relevant:f['status']='open';f['review_conflicts']=relevant
        review=f.get('review',{})
        if review.get('expires_at'):
            try:expired=datetime.fromisoformat(review['expires_at'].replace('Z','+00:00'))<=datetime.now(timezone.utc)
            except (ValueError,TypeError):expired=True
            if expired:f['status']='open';f['review_expired']=True
    result['observation_count']=len(raw)
    return result

def compare_scans(before,after):
    a=aggregate(before.get('observations',before['findings']));b=aggregate(after.get('observations',after['findings']))
    pairs=[];unmatched=list(a)
    for current in b:
        previous=next((f for f in unmatched if set(f['identity_keys']) & set(current['identity_keys'])),None)
        if previous:unmatched.remove(previous);pairs.append((previous,current))
        else:pairs.append((None,current))
    successful={t['name'] for t in after['tools'] if t['status']=='completed'}
    absent=[];unverified=[]
    for old in unmatched:
        old_sources=set(old['scanners'])
        (absent if old_sources<=successful else unverified).append(old)
    return {'new':[b for a,b in pairs if a is None],
            'absent':absent,'unverified':unverified,
            'unchanged':[b for a,b in pairs if a and a['severity']==b['severity'] and a.get('file_path')==b.get('file_path')],
            'severity_changed':[{'before':a,'after':b} for a,b in pairs if a and a['severity']!=b['severity']],
            'location_changed':[{'before':a,'after':b} for a,b in pairs if a and a.get('line_start')!=b.get('line_start')]}
