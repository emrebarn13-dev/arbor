import json
import os
import shutil
import subprocess
from pathlib import Path
import pytest
from app.architecture import analyze
from app.git_history import history


def write(root, name, text):
    file = root / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding='utf-8')
    return file


def test_python_evidence_and_no_execution(tmp_path):
    write(tmp_path, 'app/__init__.py', '')
    write(tmp_path, 'app/main.py', "from . import helpers\nimport os\nfrom app.helpers import work\nraise RuntimeError('never execute')\n")
    write(tmp_path, 'app/helpers.py', 'def work(x):\n    if x:\n        return 1\n    return 0\n')
    result = analyze(tmp_path)
    matches = [edge for edge in result['relationships'] if edge['target'] == 'app/helpers.py']
    assert {edge['line'] for edge in matches} == {1, 3}
    assert result['git']['status'] not in {'available', 'limited'}
    helper = next(row for row in result['hotspots'] if row['path'] == 'app/helpers.py')
    assert helper['fan_in'] == 1 and helper['decision_points'] == 1
    assert helper['changes'] is None and helper['score_basis'] == 'structure_only'
    assert all('never execute' not in json.dumps(file) for file in result['files'])


def test_typescript_alias_reexports_and_dynamic(tmp_path):
    write(tmp_path, 'tsconfig.json', json.dumps({'compilerOptions': {'baseUrl': '.', 'paths': {'@/*': ['src/*']}}}))
    write(tmp_path, 'src/main.ts', "import {x} from '@/lib';\nexport {y} from './other.js';\nconst m = import(name);\n// import './fake';\nconst text = \"require('fake')\";\n")
    write(tmp_path, 'src/lib.ts', 'export const x = 1;')
    write(tmp_path, 'src/other.ts', 'export const y = 2;')
    result = analyze(tmp_path)
    assert {edge['target'] for edge in result['relationships'] if edge['target']} == {'src/lib.ts', 'src/other.ts'}
    assert any(edge['kind'] == 'dynamic-unresolved' for edge in result['relationships'])
    assert not any('fake' in edge['specifier'] for edge in result['relationships'])


def test_tsx_commonjs_and_decisions(tmp_path):
    write(tmp_path, 'index.tsx', "import React from 'react';\nconst x = require('./helper');\nexport const App = () => true ? <div/> : null;\n")
    write(tmp_path, 'helper.js', 'module.exports = 1;')
    result = analyze(tmp_path)
    assert any(edge['target'] == 'helper.js' for edge in result['relationships'])
    row = next(row for row in result['hotspots'] if row['path'] == 'index.tsx')
    assert row['decision_points'] == 1 and row['functions'] == 1


def test_errors_and_limits_are_disclosed(tmp_path):
    write(tmp_path, 'bad.py', 'def x( broken')
    write(tmp_path, 'bad.ts', 'import { from !!')
    write(tmp_path, 'large.py', '#' * 500_001)
    write(tmp_path, 'good.py', 'x = 1\n')
    result = analyze(tmp_path)
    assert len(result['files']) == 1
    assert len([item for item in result['coverage'] if item['status'] != 'parsed']) == 3


def test_import_does_not_escape_root(tmp_path):
    write(tmp_path, 'main.py', 'from ...outside import secret\n')
    write(tmp_path, 'main.ts', "import x from '../outside';")
    result = analyze(tmp_path)
    assert all(edge['target'] is None for edge in result['relationships'])


def test_malformed_alias_config(tmp_path):
    write(tmp_path, 'tsconfig.json', '{"compilerOptions": []}')
    write(tmp_path, 'index.ts', "import x from '@/x';")
    result = analyze(tmp_path)
    assert result['relationships'][0]['target'] is None
    assert any('Configuration' in message for message in result['limitations'])


def git(root, *args):
    return subprocess.check_output(['git', '-c', 'safe.directory='+str(root), '-C', str(root), *args], stderr=subprocess.DEVNULL)


@pytest.mark.skipif(not shutil.which('git'), reason='Git not installed')
def test_git_history_and_shallow_clone(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    git(repo, 'init')
    git(repo, 'config', 'user.name', 'Fixture')
    git(repo, 'config', 'user.email', 'fixture@example.invalid')
    write(repo, 'helper.py', 'x=1\n')
    write(repo, 'main.py', 'import helper\n')
    git(repo, 'add', '.')
    git(repo, 'commit', '-m', 'initial')
    write(repo, 'helper.py', 'x=2\n')
    git(repo, 'add', '.')
    git(repo, 'commit', '-m', 'change')
    result = analyze(repo)
    assert result['git']['status'] == 'available'
    row = next(row for row in result['hotspots'] if row['path'] == 'helper.py')
    assert row['changes'] == 2
    assert next(row for row in result['hotspots'] if row['path'] == 'main.py')['changes'] == 1
    clone = tmp_path / 'clone'
    subprocess.run(['git', 'clone', '--depth=1', repo.as_uri(), str(clone)], check=True, capture_output=True)
    snapshot = history(clone)
    assert snapshot['shallow'] is True and snapshot['status'] == 'limited'
    sub = repo / 'nested'
    sub.mkdir()
    assert history(sub)['status'] == 'project_is_not_repository_root'


def test_api_snapshot_and_scope(tmp_path):
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    write(tmp_path, 'main.py', 'x = 1\n')
    project = client.post('/api/projects', json={'path': str(tmp_path)}, headers={'X-Arbor-Client': 'local'}).json()
    route = '/api/projects/'+project['id']+'/architecture'
    assert client.get(route).json() is None
    assert client.get(route+'/export').status_code == 404
    assert client.post(route, json={'days': 90}).status_code == 403
    assert client.post(route, json={'days': 7}, headers={'X-Arbor-Client': 'local'}).status_code == 422
    response = client.post(route, json={'days': 30}, headers={'X-Arbor-Client': 'local'})
    assert response.status_code == 200
    export = client.get(route+'/export')
    assert export.json() == response.json()
    assert 'attachment' in export.headers['content-disposition']
    assert response.json()['files'][0]['path'] == 'main.py'
    write(tmp_path, 'later.py', 'y=1\n')
    assert len(client.get(route).json()['files']) == 1
    assert len(client.post(route, json={'days': 30}, headers={'X-Arbor-Client': 'local'}).json()['files']) == 2
