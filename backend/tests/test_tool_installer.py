import asyncio
import hashlib
import io
import json
import zipfile
import tarfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app import tool_installer as installer
from app.main import app

def test_catalog_is_pinned():
    for name in [*installer.NAMES,'python','python_stdlib','pip']:
        entry=installer.CATALOG[name]
        installer.validate_download_url(entry['url'])
        assert len(entry['sha256'])==64 and int(entry['sha256'],16)
        assert '/latest/' not in entry['url']

@pytest.mark.parametrize('url',['http://github.com/release','https://evil.example/tool.exe','https://github.com.evil.example/tool.exe','https://user:password@github.com/tool','file:///C:/tool.exe'])
def test_download_source_boundary(url):
    with pytest.raises(installer.InstallError):installer.validate_download_url(url)

@pytest.mark.parametrize('name',['../outside.txt','/absolute.txt','C:/absolute.txt','..\\escape.txt'])
def test_archive_path_boundary(tmp_path,name):
    archive=tmp_path/'unsafe.zip'
    with zipfile.ZipFile(archive,'w') as z:z.writestr(name,'test fixture only')
    destination=tmp_path/'output';destination.mkdir()
    with pytest.raises(installer.InstallError):installer.extract(archive,destination)
    assert not list(destination.iterdir())

def test_archive_symlink_boundary(tmp_path):
    archive=tmp_path/'unsafe.zip'
    entry=zipfile.ZipInfo('link');entry.external_attr=(0o120777<<16)
    with zipfile.ZipFile(archive,'w') as z:z.writestr(entry,'../outside')
    with pytest.raises(installer.InstallError):installer.extract(archive,tmp_path/'out')

def test_checksum_failure(monkeypatch,tmp_path):
    class Response(io.BytesIO):
        headers={'Content-Length':'7'}
        url='https://github.com/test'
    class Opener:
        def open(self,*args,**kwargs):return Response(b'fixture')
    monkeypatch.setattr(installer.urllib.request,'build_opener',lambda *args:Opener())
    with pytest.raises(installer.InstallError,match='SHA-256'):
        installer.download('gitleaks',{'url':'https://github.com/test','sha256':'0'*64,'filename':'test'},tmp_path/'download',0,100)

def test_publish_only_after_version_check(monkeypatch,tmp_path):
    monkeypatch.setattr(installer,'TOOLS_DIR',tmp_path/'tools')
    async def check(*args):raise installer.InstallError('Version verification failed')
    def download(name,entry,path,*args):
        with zipfile.ZipFile(path,'w') as z:z.writestr('gitleaks.exe',b'TEST DATA ONLY - NOT EXECUTABLE')
    monkeypatch.setattr(installer,'download',download)
    monkeypatch.setattr(installer,'process',check)
    asyncio.run(installer.install('gitleaks'))
    assert installer.JOBS['gitleaks']['status']=='failed'
    assert installer.managed_prefix('gitleaks') is None
    assert not list((tmp_path/'tools'/'gitleaks').glob('staging-*'))

def test_managed_python_command(monkeypatch,tmp_path):
    monkeypatch.setattr(installer,'TOOLS_DIR',tmp_path/'tools')
    root=tmp_path/'tools'/'semgrep'/'current';root.mkdir(parents=True)
    (root/'python.exe').write_bytes(b'TEST ONLY')
    assert installer.managed_prefix('semgrep') is None
    (root/'arbor-install.json').write_text('{}')
    assert installer.managed_prefix('semgrep')==[str(root/'python.exe'),'-I','-m','semgrep.console_scripts.entrypoint']

def test_install_requests_require_local_origin_and_fixed_name(monkeypatch):
    started=[]
    monkeypatch.setattr(installer,'start',lambda name:started.append(name) or {'status':'queued'})
    monkeypatch.setattr('app.main.availability',lambda:[{'name':'gitleaks','available':False}])
    with TestClient(app) as client:
        assert client.post('/api/scanners/gitleaks/install').status_code==403
        assert client.post('/api/scanners/gitleaks/install',headers={'X-Arbor-Client':'local','Origin':'https://invalid.example'}).status_code==403
        assert client.post('/api/scanners/arbitrary/install',headers={'X-Arbor-Client':'local'}).status_code==422
        assert not started
        assert client.post('/api/scanners/gitleaks/install',headers={'X-Arbor-Client':'local'}).status_code==200
        assert started==['gitleaks']

def test_install_missing_only_queues_missing(monkeypatch):
    started=[]
    monkeypatch.setattr(installer,'start',lambda name:started.append(name) or {'status':'queued'})
    monkeypatch.setattr('app.main.availability',lambda:[{'name':'gitleaks','available':False,'installation':{'supported':True}},{'name':'semgrep','available':True,'installation':{'supported':True}},{'name':'cppcheck','available':False,'installation':{'supported':False}}])
    with TestClient(app) as client:
        assert client.post('/api/scanners/install-missing',headers={'X-Arbor-Client':'local'}).status_code==200
    assert started==['gitleaks']

def test_python_support_extracts_only_official_packages(tmp_path):
    archive=tmp_path/'source.tgz'
    with tarfile.open(archive,'w:gz') as source:
        for name in ['Python-3/Lib/venv/__init__.py','Python-3/Lib/ensurepip/__init__.py','Python-3/Lib/unrelated.py']:
            entry=tarfile.TarInfo(name);entry.size=4
            source.addfile(entry,io.BytesIO(b'test'))
    destination=tmp_path/'runtime';destination.mkdir()
    installer.extract_python_support(archive,destination)
    assert (destination/'Lib/venv/__init__.py').read_bytes()==b'test'
    assert not (destination/'Lib/unrelated.py').exists()
