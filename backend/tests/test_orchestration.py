import asyncio
import pytest
from app import storage
from app import runner
from app.core import normalize

def test_partial_and_first_seen(monkeypatch,tmp_path):
    f=normalize('semgrep',title='Test',category='sast',rule_id='r',severity='high')
    old={**f,'first_seen':'2020-01-01T00:00:00+00:00'}
    storage.save('scan',{'id':'old-record','created_at':'2020','project_id':'orchestration-project','status':'completed','findings':[old]})
    async def fake(name,root,timeout):
        return {'name':name,'status':'completed' if name=='semgrep' else 'failed','findings':[f.copy()] if name=='semgrep' else [],'exit_code':0 if name=='semgrep' else 2}
    monkeypatch.setattr(runner,'run_tool',fake)
    scan={'id':'partial-record','created_at':'2026','project_id':'orchestration-project','selected':['semgrep','gitleaks'],'tools':[],'findings':[],'timeout':10}
    asyncio.run(runner.run_scan(scan,{'id':'orchestration-project','path':str(tmp_path)}))
    saved=storage.get(scan['id'])
    assert saved['status']=='partial'
    assert saved['findings'][0]['first_seen']==old['first_seen']
    assert len(saved['tools'])==2

def test_cancellation_persists(monkeypatch,tmp_path):
    async def blocked(*args):await asyncio.sleep(100)
    monkeypatch.setattr(runner,'run_tool',blocked)
    scan={'id':'cancel-record','created_at':'2026','project_id':'cancel-project','selected':['gitleaks'],'tools':[],'findings':[],'timeout':10}
    async def go():
        task=asyncio.create_task(runner.run_scan(scan,{'id':'cancel-project','path':str(tmp_path)}))
        await asyncio.sleep(0)
        task.cancel()
        await task
    asyncio.run(go())
    saved=storage.get(scan['id'])
    assert saved['status']=='cancelled' and saved['tools'][0]['status']=='cancelled'

def test_pip_audit_rejects_untrusted_requirements(tmp_path):
    (tmp_path/'requirements.txt').write_text('-r other.txt\nhttps://example.invalid/pkg.tar.gz')
    result=asyncio.run(runner.run_tool('pip-audit',tmp_path,10))
    assert result['status']=='failed' and result['exit_code'] is None
