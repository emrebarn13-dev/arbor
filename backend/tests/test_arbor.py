import asyncio
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.core import normalize, redact, compare
from app.discovery import discover, graph, local_path
from app.scanners import parse, command
from app.runner import run_tool
from app.reporting import export_report
from app.main import app

FIXTURES=json.loads((Path(__file__).parent/'fixtures.json').read_text())

@pytest.mark.parametrize('name',['semgrep','gitleaks','osv-scanner','trivy','pip-audit'])
def test_parsers(name):
    findings=parse(name,FIXTURES[name])
    assert findings
    assert all(f['scanner']==name and f['id'] and f['evidence'] for f in findings)
    assert 'fixture-only-sensitive-value' not in json.dumps(findings)

def test_missing_severity_not_invented():
    f=parse('pip-audit',FIXTURES['pip-audit'])[0]
    assert f['severity']=='unknown'

def test_secret_unknown_severity():
    assert parse('gitleaks',FIXTURES['gitleaks'])[0]['severity']=='unknown'

def test_normalization_and_priority():
    a=normalize('test',title='Test',category='sast',rule_id='r',severity='ERROR',fixed_version='2',confidence='HIGH')
    b=normalize('test',title='Different message',category='sast',rule_id='r',severity='high')
    assert a['id']==b['id']
    assert a['priority']==0 and a['severity']=='unknown' and a['original_severity']=='ERROR'
    assert b['priority']==70 and b['severity']=='high'
    assert len(a['priority_factors'])==3

def test_redaction():
    data=redact({'secret':'raw','context':'token=raw password=raw Bearer abc.def.ghi','url':'https://user:pass@example.com'})
    assert 'raw' not in json.dumps(data) and 'user:pass' not in json.dumps(data)

def test_detection_and_graph(tmp_path):
    (tmp_path/'package.json').write_text(json.dumps({'dependencies':{'react':'^19'}}))
    (tmp_path/'main.py').write_text('print("hello")')
    (tmp_path/'node_modules').mkdir(); (tmp_path/'node_modules'/'ignore.js').write_text('')
    d=discover(tmp_path)
    assert d['languages']==['Python']
    assert d['frameworks'][0]['name']=='react'
    assert len(d['files'])==2
    p={'name':'test','path':str(tmp_path),'discovery':d}
    g=graph(p,[])
    assert len(g['edges'])==2
    assert all(not e['inferred'] for e in g['edges'])
    assert not any(n['type'] in {'endpoint','database'} for n in g['nodes'])

def test_path_boundary(tmp_path):
    assert local_path(str(tmp_path))==tmp_path.resolve()
    for p in ['//server/share', '\\\\server\\share',str(tmp_path.anchor)]:
        with pytest.raises((ValueError,OSError)):local_path(p)

def test_comparison():
    f=normalize('test',title='A',category='sast',severity='high')
    changed={**f,'severity':'low'}
    c=compare([f],[changed])
    assert len(c['severity_changed'])==1 and not c['new']
    assert compare([f],[])['absent']==[f]

def test_exports_safe():
    p={'name':'Test','path':'local','discovery':{}}
    s={'id':'test','created_at':'2026-01-01','status':'partial','tools':[{'name':'gitleaks','status':'completed'}],'findings':parse('gitleaks',FIXTURES['gitleaks'])}
    for fmt in ['json','csv','markdown','pdf']:
        data,mime=export_report(p,s,fmt)
        assert data and mime
        assert b'fixture-only-sensitive-value' not in data
        if fmt=='pdf': assert data.startswith(b'%PDF')

def test_api_validation(tmp_path):
    with TestClient(app) as c:
        assert c.post('/api/projects',json={'path':str(tmp_path)}).status_code==403
        headers={'X-Arbor-Client':'local'}
        assert c.post('/api/projects',json={'path':str(tmp_path)},headers={**headers,'Origin':'https://evil.example'}).status_code==403
        assert c.post('/api/projects',json={'path':'//host/share'},headers=headers).status_code==422
        p=c.post('/api/projects',json={'path':str(tmp_path)},headers=headers).json()
        body={'project_id':p['id'],'scanners':['gitleaks'],'authorized':False,'network_acknowledged':True}
        assert c.post('/api/scans',json=body,headers=headers).status_code==422
        body.update(authorized=True,scanners=['invented'])
        assert c.post('/api/scans',json=body,headers=headers).status_code==422
        assert c.get('/api/projects/'+p['id']+'/graph').status_code==200
        assert c.get('/api/projects/missing/graph').status_code==404

def test_execution_missing(monkeypatch,tmp_path):
    async def missing(*args,**kwargs):raise FileNotFoundError()
    monkeypatch.setattr(asyncio,'create_subprocess_exec',missing)
    result=asyncio.run(run_tool('gitleaks',tmp_path,10))
    assert result['status']=='unavailable' and not result['findings']

@pytest.mark.parametrize('mode',['malformed','timeout','exit','oversize'])
def test_execution_errors(monkeypatch,tmp_path,mode):
    class Stream:
        def __init__(self,err=False):self.done=False;self.err=err
        async def read(self,size):
            if self.err:return b''
            if mode=='timeout':await asyncio.sleep(1)
            if self.done:return b''
            self.done=True
            return b'x'*(17*1024*1024) if mode=='oversize' else b'not-json'
    class Process:
        returncode=None
        stdout=Stream();stderr=Stream(True)
        async def wait(self):self.returncode=2 if mode=='exit' else 0
        def kill(self):self.returncode=-9
    async def spawn(*args,**kwargs):return Process()
    monkeypatch.setattr(asyncio,'create_subprocess_exec',spawn)
    result=asyncio.run(run_tool('gitleaks',tmp_path,.01 if mode=='timeout' else 10))
    assert result['status']==('timed_out' if mode=='timeout' else 'failed')
    assert not result['findings']

def test_commands_are_argument_arrays(tmp_path):
    for tool in ['semgrep','osv-scanner','gitleaks','trivy','pip-audit']:
        args=command(tool,tmp_path/'project & not-a-shell')
        assert isinstance(args,list)
    assert '--disable-pip' in command('pip-audit',tmp_path)
    osv=command('osv-scanner',tmp_path)
    assert all(flag in osv for flag in ['--no-call-analysis=go','--no-call-analysis=rust','--no-resolve','--all-packages'])
