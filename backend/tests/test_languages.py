import asyncio
import os
import pytest
from app import scanners, tool_installer
from app.discovery import discover
from app.language_tools import source_files
from app.parsers import parse
from app.runner import run_tool


def test_source_scope_and_discovery(tmp_path):
    (tmp_path/'Main.java').write_text('class Main {}')
    (tmp_path/'main.cpp').write_text('int main(){}')
    (tmp_path/'test.sh').write_text('#!/bin/sh\n',newline='')
    (tmp_path/'node_modules').mkdir()
    (tmp_path/'node_modules'/'hidden.java').write_text('class Hidden {}')
    assert source_files(tmp_path,{'.java'}) == [str(tmp_path/'Main.java')]
    assert {'Java','C++','Shell'} <= set(discover(tmp_path)['languages'])
    with pytest.raises(ValueError,match='no matching'):source_files(tmp_path,{'.kt'})


def test_partial_reports_are_rejected():
    with pytest.raises(ValueError):parse('pmd',{'files':[],'processingErrors':[{'msg':'bad source'}]})
    with pytest.raises(ValueError):parse('cppcheck','not XML')
    with pytest.raises(ValueError):parse('cppcheck','<!DOCTYPE results><results/>')
    with pytest.raises(ValueError):parse('cppcheck','<results><errors><error id="internalError"/></errors></results>')


def test_cppcheck_diagnostic_is_not_security_severity():
    f=parse('cppcheck','<results><errors><error id="nullPointer" severity="error" msg="Null pointer"><location file="a.cpp" line="3"/></error></errors></results>')[0]
    assert f['category']=='reliability' and f['severity']=='unknown'
    assert f['line_start']==3 and f['file_path']=='a.cpp'
    assert not tool_installer.info('cppcheck')['supported']
    assert '--project' not in scanners.command('cppcheck',__import__('pathlib').Path('.'))


@pytest.mark.skipif(not os.environ.get('ARBOR_LANGUAGE_REAL_TESTS'),reason='Language test tools not configured')
def test_real_language_tools(tmp_path,monkeypatch):
    monkeypatch.setattr(tool_installer,'TOOLS_DIR',__import__('pathlib').Path(os.environ['ARBOR_TEST_MANAGED_TOOLS']))
    (tmp_path/'Broken.java').write_text('class Broken { boolean bad(Object x) { return x.equals(null); } }',encoding='utf-8')
    (tmp_path/'bad.sh').write_text('#!/bin/sh\nname="some text"\nif [ $name = value ]; then echo ok; fi\n',encoding='utf-8',newline='')
    (tmp_path/'bad.cpp').write_text('int main() { int *p = 0; return *p; }',encoding='utf-8')
    before={p.name:p.read_bytes() for p in tmp_path.iterdir()}
    for name,rule in [('pmd','EqualsNull'),('shellcheck','SC2086'),('cppcheck','nullPointer')]:
        result=asyncio.run(run_tool(name,tmp_path,60))
        assert result['status']=='completed',result
        assert rule in {f['rule_id'] for f in result['findings']},result
        assert all(f['category']=='reliability' and f['file_path'] in before for f in result['findings'])
    assert before=={p.name:p.read_bytes() for p in tmp_path.iterdir()}
