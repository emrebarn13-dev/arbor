"""Schema-oriented SARIF 2.1.0 and conservative CycloneDX 1.6 exports."""
import json
import re
import uuid
from pathlib import PurePosixPath
from urllib.parse import quote
from .core import redact
from .issues import aggregate,digest
from .inventory import package_url

SARIF_SCHEMA='https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json'

def findings(scan):return scan['findings'] if 'observations' in scan else aggregate(scan['findings'])

def sarif(project,scan):
    rules={};results=[]
    for f in findings(scan):
        rule=f.get('rule_id') or f.get('vulnerability_id') or f['category']
        if rule not in rules:
            rules[rule]={'id':rule,'shortDescription':{'text':f['title']},'properties':{'tags':f.get('cwes',[])}}
            if f.get('remediation'):rules[rule]['help']={'text':f['remediation']}
            url=next((u for u in f.get('references',[]) if u.startswith(('https://','http://'))),None)
            if url:rules[rule]['helpUri']=url
        item={'ruleId':rule,'level':{'critical':'error','high':'error','medium':'warning','low':'note','info':'note','unknown':'warning'}[f['severity']],
              'message':{'text':f['title']},'partialFingerprints':{'arborIssue/v2':f['id']},
              'properties':{'severity':f['severity'],'originalSeverity':f.get('original_severity'),'severityBasis':f.get('severity_basis','legacy unavailable'),'cwes':f.get('cwes',[]),'cvss':f.get('cvss',[]),'aliases':f.get('aliases',[]),'sources':f.get('sources',[f]),'reviewStatus':f.get('status','open'),'needsTriage':f.get('needs_triage',True)}}
        path=(f.get('file_path') or '').replace('\\','/')
        if path and not path.startswith('/') and ':' not in path and '..' not in PurePosixPath(path).parts:
            physical={'artifactLocation':{'uri':quote(path,safe='/'),'uriBaseId':'%SRCROOT%'}}
            if f.get('line_start') and f['line_start']>0:
                physical['region']={'startLine':f['line_start']}
                if f.get('line_end') and f['line_end']>=f['line_start']:physical['region']['endLine']=f['line_end']
            item['locations']=[{'physicalLocation':physical}]
        if f.get('status') in {'accepted_risk','false_positive'}:
            item['suppressions']=[{'kind':'external','status':'accepted','justification':f.get('review',{}).get('reason') or 'Legacy manual review; reason unavailable'}]
        results.append(item)
    invocation={'executionSuccessful':scan.get('status')=='completed','toolExecutionNotifications':[{'level':'error','message':{'text':t['name']+': '+t['status']+'; '+t.get('error','Coverage incomplete')}} for t in scan['tools'] if t['status']!='completed']}
    run={'tool':{'driver':{'name':'Arbor','semanticVersion':'1.4.0','rules':list(rules.values())}},'results':results,'invocations':[invocation],
         'properties':{'project':project['name'],'scanId':scan['id'],'scanStatus':scan['status'],'limitations':['Unknown importance is not clean coverage.','Manual resolved status is not proof of a verified fix.']}}
    return redact({'version':'2.1.0','$schema':SARIF_SCHEMA,'runs':[run]})

def cyclonedx(project,scan):
    components=[];seen={};root_ref='arbor-project-'+project['id']
    inventory=[*project.get('discovery',{}).get('components',[]),*scan.get('components',[])]
    for f in scan.get('observations',scan['findings']):
        if f.get('category')=='dependency':inventory.append({'name':f.get('affected_component'),'version':f.get('installed_version'),'ecosystem':f.get('ecosystem'),'manifest':f.get('file_path'),'source':f.get('scanner'),'purl':f.get('purl')})
    for p in inventory:
        if not p.get('name'):continue
        key=[p.get('ecosystem'),p['name'],p.get('version'),p.get('manifest')]
        ref='component-'+digest(key)
        if ref in seen:continue
        item={'type':'library','bom-ref':ref,'name':p['name'],'properties':[{'name':'arbor:evidence','value':str(p.get('source') or 'scanner observation')},{'name':'arbor:manifest','value':str(p.get('manifest') or 'unavailable')}]}
        if p.get('version'):item['version']=p['version']
        purl=p.get('purl') or package_url(p.get('ecosystem'),p['name'],p.get('version'))
        if purl:item['purl']=purl
        components.append(item);seen[ref]=p
    vulnerabilities=[]
    for f in findings(scan):
        if f.get('category')!='dependency' or not f.get('vulnerability_id'):continue
        v={'bom-ref':'vulnerability-'+f['id'],'id':f['vulnerability_id'],'source':{'name':f['scanner']},'description':f.get('description') or f['title'],'ratings':[]}
        for cvss in f.get('cvss',[]):
            method={'3.0':'CVSSv3','3.1':'CVSSv31','4.0':'CVSSv4'}.get(cvss['version'])
            if method:v['ratings'].append({'source':{'name':cvss['source']},'score':cvss['score'],'method':method,'vector':cvss['vector']})
        cwes=[int(c.split('-')[1]) for c in f.get('cwes',[]) if re.fullmatch(r'CWE-\d+',c)]
        if cwes:v['cwes']=cwes
        affects=[{'ref':ref} for ref,p in seen.items() if p.get('name')==f.get('affected_component') and p.get('version')==f.get('installed_version') and p.get('manifest')==f.get('file_path') and p.get('ecosystem')==f.get('ecosystem')]
        if affects:v['affects']=affects
        if f.get('remediation'):v['recommendation']=f['remediation']
        vulnerabilities.append(v)
    return redact({'$schema':'http://cyclonedx.org/schema/bom-1.6.schema.json','bomFormat':'CycloneDX','specVersion':'1.6','serialNumber':'urn:uuid:'+str(uuid.uuid5(uuid.NAMESPACE_URL,'arbor:'+scan['id'])),'version':1,
        'metadata':{'component':{'type':'application','bom-ref':root_ref,'name':project['name']},'properties':[{'name':'arbor:inventoryScope','value':'Observed manifests and scanner inventory; not a complete build/runtime SBOM.'},{'name':'arbor:manifestCoverage','value':json.dumps(project.get('discovery',{}).get('inventory_coverage',[]))},{'name':'arbor:scanStatus','value':scan['status']}]},
        'components':components,'vulnerabilities':vulnerabilities,'compositions':[{'aggregate':'incomplete','assemblies':[root_ref]}]})
