import json
from app.cli import read_policy,gate
from app.issues import present
from app.core import normalize
import pytest

def example(status='completed',severity='high',category='sast'):
    return present({'id':'s','project_id':'p','status':status,'tools':[],'findings':[normalize('test',title='Example',category=category,severity=severity)]})

def test_gate_distinguishes_incomplete_and_blocked():
    p=read_policy(None)
    assert gate(example(),p)['exit_code']==1
    assert gate(example('failed','low'),p)['exit_code']==2
    assert gate(example(severity='low'),p)['exit_code']==0
    assert gate(example(severity='unknown'),p)['exit_code']==1
    assert gate(example(severity='info',category='secret'),p)['exit_code']==1

def test_expired_suppression_does_not_pass_gate(tmp_path):
    s=example();f=s['findings'][0]
    p=read_policy(None);p['suppressions']=[{'issue_id':f['id'],'reason':'Reviewed time limited exception','expires_at':'2000-01-01T00:00:00Z'}]
    assert gate(s,p)['exit_code']==1
    p['suppressions'][0]['expires_at']='2099-01-01T00:00:00Z'
    assert gate(s,p)['exit_code']==0
    path=tmp_path/'policy.json';p['suppressions'][0]['reason']='short';path.write_text(json.dumps(p))
    with pytest.raises(ValueError):read_policy(path)

@pytest.mark.parametrize('reason',[None,123,{},[]])
def test_policy_non_text_reason_is_configuration_error(tmp_path,reason):
    path=tmp_path/'policy.json'
    path.write_text(json.dumps({'version':1,'suppressions':[{'issue_id':'id','reason':reason,'expires_at':'2099-01-01T00:00:00Z'}]}))
    with pytest.raises(ValueError):read_policy(path)
