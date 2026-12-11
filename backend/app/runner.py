import asyncio
import json
import os
import time
from pathlib import Path
from . import storage
from .core import now
from .scanners import command, parse
from .processes import spawn
from .inventory import scanner_components

TASKS = {}
LIMIT = 16 * 1024 * 1024

async def run_tool(name, root, timeout):
    start = time.monotonic()
    status = {'name':name,'status':'running','started_at':now(),'exit_code':None,'duration':0,'findings':[]}
    proc = None
    try:
        if name == 'pip-audit':
            req = root/'requirements.txt'
            if not req.is_file(): raise ValueError('No root requirements.txt; pip-audit skipped. Use a fully pinned requirements file.')
            text = req.read_text(encoding='utf-8')
            import re
            if any(line.strip() and not line.lstrip().startswith('#') and not re.fullmatch(r'[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!-]+',line.strip()) for line in text.splitlines()):
                raise ValueError('pip-audit requires plain pinned name==version lines; includes, URLs, options and editable installs are rejected to avoid executing project code.')
        proc = await spawn(*command(name,root),cwd=storage.DATA,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,creationflags=0x08000000 if os.name=='nt' else 0,env={**os.environ,'SEMGREP_SEND_METRICS':'off','DO_NOT_TRACK':'1','SEMGREP_LOG_FILE':os.devnull,'SEMGREP_SETTINGS_FILE':str(storage.DATA/'semgrep-settings.yml'),'SEMGREP_VERSION_CACHE_PATH':str(storage.DATA/'semgrep-version')})
        async def bounded(stream):
            result = bytearray()
            while chunk := await stream.read(65536):
                result.extend(chunk)
                if len(result)>LIMIT: raise ValueError('Scanner output exceeded 16 MiB; narrow the project scope')
            return bytes(result)
        async with asyncio.timeout(timeout):
            stdout, stderr = await asyncio.gather(bounded(proc.stdout), bounded(proc.stderr))
            await proc.wait()
        status['exit_code'] = proc.returncode
        accepted = {'gitleaks':{0,10},'osv-scanner':{0,1},'pip-audit':{0,1},'semgrep':{0,1},'trivy':{0},'ruff':{0,1},'biome':{0,1},'pmd':{0,4},'cppcheck':{0,10},'shellcheck':{0,1}}[name]
        if proc.returncode not in accepted: raise ValueError('Scanner exited unsuccessfully. Raw output was withheld because it may contain source or credentials. Check scanner compatibility and installation.')
        doc = stderr.decode('utf-8') if name=='cppcheck' else json.loads(stdout)
        if name == 'semgrep' and doc.get('errors'): raise ValueError('Semgrep reported scan errors; this scanner result is incomplete')
        findings = parse(name,doc)
        components=scanner_components(name,doc)
        for f in findings:
            path = f.get('file_path')
            if path:
                p = Path(path)
                if name=='biome' and not p.is_absolute():p=storage.DATA/p
                try:
                    f['file_path'] = (p if p.is_absolute() else root/p).resolve().relative_to(root).as_posix()
                except ValueError:
                    f['file_path'] = None
        # Recalculate identity after path canonicalization.
        import hashlib
        for f in findings:
            f['legacy_observation_id']=hashlib.sha256(str([name,f['rule_id'],f['vulnerability_id'],f['affected_component'],f['file_path'],f['line_start']]).encode()).hexdigest()[:24]
            key=[name,f['rule_id'],f['vulnerability_id'],f['affected_component'],f['file_path'],f.get('scanner_fingerprint') or f['line_start']]
            if f['category']=='dependency':key.extend([f.get('ecosystem'),f.get('installed_version')])
            f['id'] = hashlib.sha256(str(key).encode()).hexdigest()[:24]
        for c in components:
            path=c.get('manifest')
            if path:
                try:c['manifest']=(Path(path) if Path(path).is_absolute() else root/path).resolve().relative_to(root).as_posix()
                except ValueError:c['manifest']=None
        status.update(status='completed',findings=list({f['id']:f for f in findings}.values()),components=components)
    except FileNotFoundError: status.update(status='unavailable',error='Executable not found on PATH. See Settings for installation guidance.')
    except TimeoutError: status.update(status='timed_out',error=f'Timeout after {timeout} seconds')
    except asyncio.CancelledError:
        status.update(status='cancelled',error='Cancelled by user')
        raise
    except (ValueError,KeyError,TypeError,OSError,AttributeError,IndexError) as e:
        # Parser errors can embed scanner data: return only a safe classification.
        status.update(status='failed',error=str(e) if isinstance(e,ValueError) and not isinstance(e,json.JSONDecodeError) and str(e).startswith(('Scanner ','No root ','pip-audit ','Semgrep ')) else 'Invalid scanner output or execution error; no results accepted.')
    finally:
        if proc and proc.returncode is None:
            proc.kill()
            await proc.wait()
        status['duration'] = round(time.monotonic()-start,2)
    return status

async def run_scan(scan, project):
    try:
        for name in scan['selected']:
            scan['tools'].append({'name':name,'status':'running'})
            storage.save('scan',scan)
            result = await run_tool(name,Path(project['path']),scan['timeout'])
            scan['tools'][-1] = result
            fresh=result.pop('findings',[])
            scan.setdefault('components',[]).extend(result.pop('components',[]))
            previous={}
            for old in sorted(storage.all_records('scan'),key=lambda s:s['created_at'],reverse=True):
                if old['project_id']==project['id'] and old['id']!=scan['id']:
                    for f in old['findings']: previous.setdefault(f['id'],f)
            for f in fresh:
                old=previous.get(f['id']) or previous.get(f.get('legacy_observation_id'))
                if old:f['first_seen']=old['first_seen']
            scan['findings'].extend(fresh)
            storage.save('scan',scan)
        statuses = [x['status'] for x in scan['tools']]
        scan['status'] = 'completed' if all(s=='completed' for s in statuses) else ('partial' if 'completed' in statuses else 'failed')
    except asyncio.CancelledError:
        scan['status']='cancelled'
        if scan['tools'] and scan['tools'][-1]['status']=='running': scan['tools'][-1]['status']='cancelled'
    except Exception:
        scan['status']='failed'
        scan['error']='Orchestration failed; historical records are preserved.'
    finally:
        scan['finished_at']=now()
        storage.save('scan',scan)
        TASKS.pop(scan['id'],None)
