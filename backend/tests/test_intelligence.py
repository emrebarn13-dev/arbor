import copy
import json
from pathlib import Path
import pytest
from jsonschema import validators
from referencing import Registry, Resource
from app.core import normalize
from app.issues import aggregate, present, compare_scans
from app.standards import sarif, cyclonedx
from app.discovery import discover
from app.scanners import parse
from app import storage
from app.main import app
from fastapi.testclient import TestClient
from app.parsers import ecosystem
from app.inventory import package_url,scanner_components

VECTOR='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

def dependency(scanner='osv-scanner',**extra):
    data=dict(title='Test advisory',category='dependency',severity='high',vulnerability_id='CVE-2026-12345',aliases=['GHSA-TEST-1234'],affected_component='Example_Pkg',ecosystem='pypi',installed_version='1.0',file_path='requirements.txt',cwes=['CWE-89: SQL injection'],cvss=[{'vector':VECTOR,'source':'fixture'}])
    data.update(extra)
    return normalize(scanner,**data)

def scan(items,tools=None,**extra):
    return dict(id='scan',project_id='project',status='completed',created_at='2026-01-01T00:00:00Z',findings=items,tools=tools or [],**extra)

def test_alias_correlation_preserves_sources_and_conflicts():
    a=dependency();b=dependency('pip-audit',severity='medium',affected_component='example-pkg',vulnerability_id='GHSA-TEST-1234',aliases=[])
    original=copy.deepcopy([a,b]);issues=aggregate([a,b])
    assert len(issues)==1 and len(issues[0]['sources'])==2
    assert issues[0]['severity']=='high' and issues[0]['severity_conflict']
    assert issues[0]['cwes']==['CWE-89'] and issues[0]['cvss'][0]['score']==9.8
    assert [a,b]==original

@pytest.mark.parametrize('change',[{'ecosystem':'npm'},{'installed_version':'2.0'},{'file_path':'nested/requirements.txt'},{'affected_component':'different'},{'aliases':[],'vulnerability_id':'CVE-2026-99999'},{'ecosystem':None}])
def test_no_speculative_dependency_merge(change):
    assert len(aggregate([dependency(),dependency('trivy',**change)]))==2

def test_cvss_invalid_vector_ignored_and_severity_derived_only_when_unknown():
    assert dependency(severity=None)['severity']=='critical'
    assert dependency(severity='medium')['severity']=='medium'
    f=dependency(severity=None,cvss=[{'vector':'CVSS:3.1/invalid'}])
    assert f['severity']=='unknown' and f['cvss']==[]

def test_cvss4_threat_metrics_do_not_change_base_score():
    base='CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
    f=dependency(severity=None,cvss=[{'vector':base+'/E:P','source':'fixture'}])
    assert f['cvss'][0]['score']==9.3 and f['severity']=='critical'
    assert f['cvss'][0]['vector']==base and f['cvss'][0]['original_vector']==base+'/E:P'

def test_legacy_review_migration_expiry_and_conflict():
    a=dependency();b=dependency('pip-audit');s=scan([a,b])
    review={'id':'project:'+a['id'],'status':'accepted_risk','reason':'Time bounded exception','expires_at':'2000-01-01T00:00:00Z'}
    issue=present(s,[review])['findings'][0]
    assert issue['status']=='open' and issue['review_expired'] and s['findings']==[a,b]
    review['expires_at']=None
    assert present(s,[review])['findings'][0]['status']=='accepted_risk'
    conflict={'id':'project:'+b['id'],'status':'false_positive'}
    assert present(s,[review,conflict])['findings'][0]['status']=='open'

def test_history_requires_previous_scanner_coverage():
    a=dependency();b=dependency('pip-audit')
    before=scan([a,b]);after=scan([],tools=[{'name':'osv-scanner','status':'completed'},{'name':'pip-audit','status':'failed'}])
    result=compare_scans(before,after)
    assert len(result['unverified'])==1 and result['absent']==[]
    after['tools'][1]['status']='completed'
    assert len(compare_scans(before,after)['absent'])==1

def test_fingerprint_line_movement_not_new_issue():
    a=normalize('semgrep',title='A',category='sast',rule_id='r',scanner_fingerprint='stable',file_path='a.py',line_start=3)
    b={**a,'line_start':10}
    result=compare_scans(scan([a]),scan([b]))
    assert not result['new'] and len(result['location_changed'])==1

def test_multiple_versions_have_distinct_observation_identity():
    assert dependency(installed_version='1.0')['id']!=dependency(installed_version='2.0')['id']

@pytest.mark.parametrize('provider,canonical',[('PyPI','pypi'),('Go','go'),('crates.io','cargo'),('Maven','maven'),('npm','npm'),('NuGet','nuget')])
def test_provider_ecosystem_names(provider,canonical):
    assert ecosystem(provider)==canonical

def test_real_adapter_shapes_correlate_and_preserve_nonvulnerable_inventory():
    osv={'results':[{'source':{'path':'requirements.txt'},'packages':[{'package':{'name':'example_pkg','version':'1.0','ecosystem':'PyPI'},'vulnerabilities':[{'id':'CVE-2026-12345','aliases':['GHSA-TEST-1234']}]},{'package':{'name':'clean','version':'2.0','ecosystem':'PyPI'},'vulnerabilities':[]}]}]}
    pip={'dependencies':[{'name':'example-pkg','version':'1.0','vulns':[{'id':'GHSA-TEST-1234','aliases':['CVE-2026-12345']}]}]}
    issues=aggregate(parse('osv-scanner',osv)+parse('pip-audit',pip))
    assert len(issues)==1 and issues[0]['scanners']==['osv-scanner','pip-audit']
    assert len(scanner_components('osv-scanner',osv))==2

def test_maven_package_url_namespace():
    assert package_url('maven','org.example:library','1.0')=='pkg:maven/org.example/library@1.0'

def test_alias_bridge_is_order_independent():
    a=dependency(aliases=[]);b=dependency('pip-audit',vulnerability_id='GHSA-TEST-1234',aliases=[])
    bridge=dependency('trivy')
    assert len(aggregate([a,b,bridge]))==len(aggregate([bridge,b,a]))==1

def test_review_requires_reason_and_records_audit_without_mutating_scan():
    raw=scan([dependency()]);raw['id']='review-api-test';storage.save('scan',raw)
    issue=present(raw)['findings'][0]
    headers={'X-Arbor-Client':'local'}
    with TestClient(app) as c:
        url='/api/scans/'+raw['id']+'/findings/'+issue['id']
        assert c.patch(url,json={'status':'false_positive'},headers=headers).status_code==422
        assert c.patch(url,json={'status':'accepted_risk','reason':'Reviewed exception','expires_at':'2000-01-01T00:00:00Z'},headers=headers).status_code==422
        r=c.patch(url,json={'status':'false_positive','reason':'Test fixture confirmed benign'},headers=headers)
        assert r.status_code==200
        audit=c.get('/api/audit?project_id=project').json()
        assert any(e['issue_id']==issue['id'] and e['after']['reason']=='Test fixture confirmed benign' for e in audit)
    assert storage.get(raw['id'],'scan')==raw

def test_semgrep_metadata_and_safe_trace():
    doc={'results':[{'check_id':'r','path':'a.py','start':{'line':2},'end':{'line':2},'extra':{'severity':'ERROR','message':'Issue','lines':'secret payload must not survive','metadata':{'impact':'HIGH','cwe':['CWE-78: command injection'],'confidence':'HIGH'},'dataflow_trace':{'taint_source':['CliLoc',{'path':'a.py','start':{'line':1},'end':{'line':1}},'raw source must not survive']}}}]}
    f=parse('semgrep',doc)[0]
    assert f['original_severity']=='ERROR' and f['severity']=='high' and f['cwes']==['CWE-78']
    assert 'must not survive' not in json.dumps(f)

def test_manifest_inventory_declared_constraints_not_resolved_versions(tmp_path):
    (tmp_path/'package.json').write_text(json.dumps({'dependencies':{'react':'^19.0.0'}}))
    (tmp_path/'package-lock.json').write_text(json.dumps({'lockfileVersion':3,'packages':{'':{},'node_modules/react':{'version':'19.0.1'}}}))
    d=discover(tmp_path)
    assert any(c['name']=='react' and c['version'] is None for c in d['components'])
    assert any(c['version']=='19.0.1' for c in d['components'])

def test_malformed_manifests_remain_visible_as_coverage_gaps(tmp_path):
    (tmp_path/'package.json').write_text('[]')
    (tmp_path/'package-lock.json').write_text('{"packages":{"node_modules/x":null}}')
    d=discover(tmp_path)
    assert len(d['files'])==2
    assert any(c['status']=='parse_error' for c in d['inventory_coverage'])

@pytest.mark.parametrize('format',['sarif','cyclonedx'])
@pytest.mark.parametrize('vector',[VECTOR,'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'])
def test_official_standard_schema_offline(format,vector):
    schemas=Path(__file__).parent/'schemas'
    docs={p.name:json.loads(p.read_text(encoding='utf-8')) for p in schemas.glob('*.json') if p.name!='SOURCES.json'}
    registry=Registry()
    for name,doc in docs.items():
        resource=Resource.from_contents(doc)
        for uri in [doc.get('$id'),doc.get('id'),'http://cyclonedx.org/schema/'+name,'https://cyclonedx.org/schema/'+name]:
            if uri:registry=registry.with_resource(uri,resource)
    p={'id':'project','name':'Test','discovery':{'components':[{'name':'safe-package','version':'2.0','ecosystem':'npm','manifest':'package-lock.json'}]}}
    s=present(scan([dependency(cvss=[{'vector':vector,'source':'fixture'}])],tools=[{'name':'osv-scanner','status':'completed'}]))
    data=sarif(p,s) if format=='sarif' else cyclonedx(p,s)
    schema=docs['sarif.json' if format=='sarif' else 'bom-1.6.schema.json']
    validator=validators.validator_for(schema)(schema,registry=registry)
    validator.validate(data)
    if format=='cyclonedx':assert len(data['components'])==2 and data['compositions'][0]['aggregate']=='incomplete'
