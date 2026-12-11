"""User-requested, per-user Windows scanner installation from a pinned catalog."""
import asyncio
import hashlib
import json
import os
import platform
import shutil
import stat
import tarfile
import time
import traceback
import urllib.request
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from .storage import DATA
from .processes import spawn

CATALOG=json.loads(Path(__file__).with_name('tool_catalog.json').read_text(encoding='utf-8'))
TOOLS_DIR=DATA/'tools'
PYTHON_MODULES={'semgrep':'semgrep.console_scripts.entrypoint','pip-audit':'pip_audit'}
NAMES=('semgrep','osv-scanner','gitleaks','trivy','pip-audit','ruff','biome','pmd','cppcheck','shellcheck')
JOBS={}
TASKS={}
GATE=asyncio.Lock()
ACTIVE={'queued','downloading','verifying','extracting','installing','checking'}
ALLOWED_DOWNLOAD_HOSTS={'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com','www.python.org','files.pythonhosted.org'}

def supported():
    return os.name=='nt' and platform.machine().lower() in {'amd64','x86_64'}

def managed_prefix(name):
    root=TOOLS_DIR/name/'current'
    receipt=root/'arbor-install.json'
    if name not in NAMES or not receipt.is_file():return None
    if name=='pmd':
        java=shutil.which('java')
        return [java,'-cp',str(root/'lib'/'*'),'net.sourceforge.pmd.cli.PmdCli'] if java and (root/'lib').is_dir() else None
    executable=root/('python.exe' if name in PYTHON_MODULES else name+'.exe')
    if not executable.is_file():return None
    return [str(executable),'-I','-m',PYTHON_MODULES[name]] if name in PYTHON_MODULES else [str(executable)]

def info(name):
    job=JOBS.get(name,{'status':'idle','progress':0})
    return {'supported':supported() and name!='cppcheck','version':CATALOG[name]['version'],'source':'PyPI + python.org' if name in PYTHON_MODULES else 'Official distribution (manual)' if name=='cppcheck' else 'Official GitHub release','destination':str(TOOLS_DIR/name),**job}

class InstallError(Exception):pass

def update(name,status,progress,message):
    JOBS[name]={**JOBS.get(name,{}),'status':status,'progress':progress,'message':message}

class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        validate_download_url(newurl)
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def validate_download_url(url):
    parsed=urlsplit(url)
    if parsed.scheme!='https' or parsed.hostname not in ALLOWED_DOWNLOAD_HOSTS or parsed.username or parsed.password:
        raise InstallError('Download source is not in the official source allowlist.')

def download(name,entry,path,start,end):
    validate_download_url(entry['url'])
    opener=urllib.request.build_opener(SafeRedirect())
    request=urllib.request.Request(entry['url'],headers={'User-Agent':'Arbor/1.0.1'})
    digest=hashlib.sha256();total=0;started=time.monotonic()
    with opener.open(request,timeout=45) as response, path.open('wb') as out:
        validate_download_url(response.url)
        length=int(response.headers.get('Content-Length') or 0)
        if length>512*1024*1024:raise InstallError('Download exceeds the 512 MiB limit.')
        while chunk:=response.read(262144):
            total+=len(chunk)
            if total>512*1024*1024 or time.monotonic()-started>600:raise InstallError('Download exceeded its size or time limit. Retry on a stable connection.')
            digest.update(chunk);out.write(chunk)
            update(name,'downloading',min(end,start+int((end-start)*total/length)) if length else start,f'Downloading {entry["filename"]} ({total//1048576} MiB)')
    update(name,'verifying',end,'Verifying SHA-256 integrity')
    if digest.hexdigest()!=entry['sha256']:raise InstallError('SHA-256 verification failed. The downloaded file was not installed.')

def extract(archive,destination):
    destination=destination.resolve();total=0
    with zipfile.ZipFile(archive) as z:
        if len(z.infolist())>30000:raise InstallError('Archive contains too many files.')
        for entry in z.infolist():
            target=(destination/entry.filename).resolve()
            mode=entry.external_attr>>16
            if not target.is_relative_to(destination) or stat.S_ISLNK(mode) or '\\' in entry.filename or ':' in entry.filename:
                raise InstallError('Archive contains an unsafe path or symbolic link.')
            total+=entry.file_size
            if total>1024*1024*1024:raise InstallError('Expanded archive exceeds 1 GiB.')
        z.extractall(destination)

def extract_python_support(archive,destination):
    # The embeddable distribution omits venv/ensurepip. pip-audit imports venv
    # even when dependency resolution is disabled. Supply the original stdlib,
    # never a stub, from the matching hash-verified official CPython source.
    total=0;destination=destination.resolve()
    with tarfile.open(archive,'r:gz') as source:
        for member in source:
            parts=Path(member.name).parts
            if len(parts)<3 or parts[1]!='Lib' or parts[2] not in {'venv','ensurepip'}:continue
            target=(destination/Path(*parts[1:])).resolve()
            if not target.is_relative_to(destination) or not (member.isfile() or member.isdir()):raise InstallError('Unsafe Python runtime support archive.')
            total+=member.size
            if total>32*1024*1024:raise InstallError('Python support files exceed the size limit.')
            if member.isdir():target.mkdir(parents=True,exist_ok=True)
            else:
                target.parent.mkdir(parents=True,exist_ok=True)
                with source.extractfile(member) as src,target.open('wb') as out:shutil.copyfileobj(src,out)

async def process(args,cwd,timeout=900):
    env={**os.environ,'PYTHONNOUSERSITE':'1','PIP_CONFIG_FILE':os.devnull,'DO_NOT_TRACK':'1','SEMGREP_SEND_METRICS':'off','SEMGREP_ENABLE_VERSION_CHECK':'0','SEMGREP_SETTINGS_FILE':str(cwd/'semgrep-settings.yml'),'SEMGREP_LOG_FILE':os.devnull,'SEMGREP_VERSION_CACHE_PATH':str(cwd/'semgrep-version')}
    for key in ('PYTHONPATH','PYTHONHOME'):env.pop(key,None)
    proc=await spawn(*args,cwd=cwd,env=env,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT,creationflags=0x08000000 if os.name=='nt' else 0)
    async def read():
        size=0;tail=b''
        while chunk:=await proc.stdout.read(65536):
            size+=len(chunk)
            tail=(tail+chunk)[-32768:]
            if size>8*1024*1024:raise InstallError('Installer output exceeded the safe limit.')
        from .core import redact
        (cwd.parent/'install.log').write_text(redact(tail.decode('utf-8',errors='replace')),encoding='utf-8')
        return await proc.wait()
    try:
        async with asyncio.timeout(timeout):code=await read()
        if code!=0:raise InstallError('The package installer or version check failed. Check connectivity and disk space, then retry. Only prebuilt Windows wheels are accepted. Details are saved in the tool folder’s install.log.')
    finally:
        if proc.returncode is None:
            proc.kill();await proc.wait()

async def install(name):
    stage=None
    try:
        async with GATE:
            if managed_prefix(name):
                update(name,'completed',100,'Installed in Arbor');return
            parent=TOOLS_DIR/name;parent.mkdir(parents=True,exist_ok=True)
            stage=parent/('staging-'+uuid.uuid4().hex);stage.mkdir()
            entry=CATALOG[name]
            if name in PYTHON_MODULES:
                python_archive=stage/'python.zip'
                await asyncio.to_thread(download,name,CATALOG['python'],python_archive,1,20)
                update(name,'extracting',22,'Preparing a private Python runtime')
                await asyncio.to_thread(extract,python_archive,stage)
                python_archive.unlink()
                pth=next(stage.glob('python*._pth'))
                python_zip=next(stage.glob('python3*.zip')).name
                pth.write_text(python_zip+'\n.\nLib\nLib/site-packages\nimport site\n',encoding='utf-8')
                support=stage/'python-support.tgz'
                await asyncio.to_thread(download,name,CATALOG['python_stdlib'],support,23,28)
                await asyncio.to_thread(extract_python_support,support,stage);support.unlink()
                packages=stage/'Lib'/'site-packages';packages.mkdir(parents=True,exist_ok=True)
                pip_wheel=stage/CATALOG['pip']['filename']
                await asyncio.to_thread(download,name,CATALOG['pip'],pip_wheel,29,32)
                await asyncio.to_thread(extract,pip_wheel,packages);pip_wheel.unlink()
                wheel=stage/entry['filename']
                await asyncio.to_thread(download,name,entry,wheel,33,55)
                update(name,'installing',60,'Installing verified package and binary dependencies from PyPI. This may take several minutes.')
                await process([str(stage/'python.exe'),'-I','-m','pip','--isolated','--disable-pip-version-check','--no-input','install','--only-binary=:all:','--no-warn-script-location','--no-cache-dir','--index-url','https://pypi.org/simple',str(wheel)],stage)
                wheel.unlink()
                prefix=[str(stage/'python.exe'),'-I','-m',PYTHON_MODULES[name]]
            else:
                archive=stage/entry['filename']
                await asyncio.to_thread(download,name,entry,archive,1,75)
                if entry['kind']=='zip':
                    update(name,'extracting',80,'Extracting verified official release')
                    await asyncio.to_thread(extract,archive,stage);archive.unlink()
                    if name=='pmd':
                        lib=next(stage.glob('*/lib'),None)
                        if lib is None:raise InstallError('Official PMD archive has no library directory.')
                        shutil.move(str(lib),str(stage/'lib'))
                    if name=='shellcheck':
                        candidates=list(stage.rglob('shellcheck.exe'))
                        if len(candidates)!=1:raise InstallError('Official ShellCheck archive has an unexpected layout.')
                        if candidates[0]!=stage/'shellcheck.exe':shutil.move(str(candidates[0]),str(stage/'shellcheck.exe'))
                    if name=='ruff':
                        # Official Ruff archives contain a platform subdirectory.
                        candidates=list(stage.rglob('ruff.exe'))
                        if len(candidates)!=1:raise InstallError('Official archive has an unexpected executable layout.')
                        if candidates[0]!=stage/'ruff.exe':shutil.move(str(candidates[0]),str(stage/'ruff.exe'))
                elif archive.name!=name+'.exe':archive.rename(stage/(name+'.exe'))
                if name=='pmd':
                    java=shutil.which('java')
                    if not java:raise InstallError('PMD requires Java on PATH. Install a supported Java runtime and retry.')
                    prefix=[java,'-cp',str(stage/'lib'/'*'),'net.sourceforge.pmd.cli.PmdCli']
                else:
                    if not (stage/(name+'.exe')).is_file():raise InstallError('Official archive does not contain the expected executable.')
                    prefix=[str(stage/(name+'.exe'))]
            update(name,'checking',95,'Checking the installed executable')
            await process(prefix+['--version'],stage,90)
            current=parent/'current'
            if current.exists():current.rename(parent/('previous-'+uuid.uuid4().hex))
            stage.rename(current);stage=current
            if name in PYTHON_MODULES:
                # Windows console launchers contain an absolute interpreter
                # path. Regenerate them after relocation so Semgrep's internal
                # pysemgrep fallback can use the private runtime correctly.
                regenerate="import os,sys; from importlib.metadata import distributions; from pip._vendor.distlib.scripts import ScriptMaker; m=ScriptMaker(None,os.path.join(sys.prefix,'Scripts')); m.executable=sys.executable; m.clobber=True; m.variants={''}; [m.make(e.name+' = '+e.value) for d in distributions() for e in d.entry_points if e.group=='console_scripts']"
                await process([str(current/'python.exe'),'-I','-c',regenerate],current,90)
                await process([str(current/'python.exe'),'-I','-m',PYTHON_MODULES[name],'--version'],current,90)
                if name=='semgrep':await process([str(current/'Scripts'/'pysemgrep.exe'),'--version'],current,90)
            (current/'arbor-install.json').write_text(json.dumps({'name':name,'version':entry['version'],'sha256':entry['sha256'],'installed_at':time.time()}),encoding='utf-8')
            stage=None
            update(name,'completed',100,'Installed and ready. No restart required.')
    except asyncio.CancelledError:
        update(name,'failed',0,'Installation interrupted. You can retry.');raise
    except Exception as e:
        from .core import redact
        try:
            parent=TOOLS_DIR/name;parent.mkdir(parents=True,exist_ok=True)
            (parent/'install-error.log').write_text(redact(''.join(traceback.format_exception(e))),encoding='utf-8')
        except OSError:pass
        message=str(e) if isinstance(e,InstallError) else 'Download or installation failed. Check your connection, available disk space, and retry.'
        update(name,'failed',0,message)
    finally:
        # Remove only our own unpublished staging directory within the managed tools root.
        if stage and stage.resolve().is_relative_to(TOOLS_DIR.resolve()):shutil.rmtree(stage,ignore_errors=True)
        TASKS.pop(name,None)

def start(name):
    if name=='cppcheck':raise InstallError('Install Cppcheck from its official distribution and add it to PATH; automatic MSI installation is not supported.')
    if not supported():raise InstallError('One-click installation currently supports Windows x64 only.')
    if name in TASKS:return info(name)
    update(name,'queued',0,'Waiting to install from official sources')
    TASKS[name]=asyncio.create_task(install(name))
    return info(name)
