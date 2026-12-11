import asyncio
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from app import runner, scanners, tool_installer
from app.main import app, ScanInput
from app.parsers import parse
from app.handoff import guidance


def test_reliability_not_security_severity():
    findings = parse('ruff', [{'code':'F821','message':'Undefined name','filename':'a.py',
        'location':{'row':2},'end_location':{'row':2}}])
    f = findings[0]
    assert f['category'] == 'reliability'
    assert f['severity'] == 'unknown' and f['needs_triage']
    assert f['priority'] == 30 and f['line_start'] == 2
    assert 'not a confirmed security vulnerability' in guidance(f)


def test_biome_report_validation():
    with pytest.raises(ValueError):
        parse('biome', {'summary':{'diagnosticsNotPrinted':2},'diagnostics':[]})
    with pytest.raises(ValueError):
        parse('biome', {'diagnostics':[{'category':'configuration','message':'Invalid config'}]})


def test_settings_and_api_accept_both_tools():
    result = TestClient(app).get('/api/settings').json()['scanners']
    assert len(result) == 10
    assert {t['name'] for t in result if t.get('domain')=='reliability'} == {'ruff','biome','pmd','cppcheck','shellcheck'}
    ScanInput(project_id='p',scanners=list(scanners.TOOLS),authorized=True,network_acknowledged=True)
    assert all(tool_installer.CATALOG[t]['sha256'] for t in ['ruff','biome'])


def test_commands_do_not_load_project_config_or_apply_fixes(tmp_path):
    ruff = scanners.command('ruff',tmp_path)
    biome = scanners.command('biome',tmp_path)
    assert '--isolated' in ruff and '--no-cache' in ruff
    assert any(a.startswith('--config-path=') for a in biome)
    assert '--fix' not in ruff and '--write' not in biome


@pytest.mark.skipif(not os.environ.get('ARBOR_RUFF_PATH') or not os.environ.get('ARBOR_BIOME_PATH'),reason='Real scanner paths not configured')
def test_real_correctness_scanners(tmp_path):
    (tmp_path/'bad.py').write_text('def broken(items=[]):\n    return missing_name\n',encoding='utf-8')
    (tmp_path/'bad.ts').write_text('function broken() {\n return missingName;\n console.log("unreachable");\n}\n',encoding='utf-8')
    # Project lint policy must not suppress Arbor's review policy.
    (tmp_path/'ruff.toml').write_text('[lint]\nignore=["ALL"]\n',encoding='utf-8')
    (tmp_path/'biome.json').write_text('{"linter":{"enabled":false}}',encoding='utf-8')
    before = {p.name:p.read_bytes() for p in tmp_path.iterdir()}
    for name, expected in [('ruff',{'F821','B006'}),('biome',{'lint/correctness/noUndeclaredVariables','lint/correctness/noUnreachable'})]:
        result = asyncio.run(runner.run_tool(name,tmp_path,30))
        assert result['status']=='completed',result
        assert expected <= {f['rule_id'] for f in result['findings']}
        assert all(f['file_path'] in {'bad.py','bad.ts'} and f['category']=='reliability' for f in result['findings'])
    assert before == {p.name:p.read_bytes() for p in tmp_path.iterdir()}
