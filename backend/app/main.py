import asyncio
import secrets
import os
from contextlib import asynccontextmanager
from typing import Literal
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from . import storage
from .core import now, compare, redact
from .discovery import discover, local_path, graph
from .scanners import availability, TOOLS
from .runner import TASKS, run_scan
from .reporting import export_report
from . import tool_installer
from .issues import present,compare_scans as correlate_scans

@asynccontextmanager
async def lifespan(app):
    for scan in storage.all_records('scan'):
        if scan['status']=='running':
            scan.update(status='interrupted',finished_at=now())
            for tool in scan['tools']:
                if tool['status']=='running': tool['status']='interrupted'
            storage.save('scan',scan)
    yield
    tasks = list(TASKS.values())+list(tool_installer.TASKS.values())
    for t in tasks: t.cancel()
    await asyncio.gather(*tasks,return_exceptions=True)

app = FastAPI(title='Arbor',version='1.5.0',lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost','testserver'])

@app.middleware('http')
async def local_boundary(request: Request, call_next):
    origin = request.headers.get('origin')
    allowed_origins={'http://127.0.0.1:3000','http://localhost:3000','http://127.0.0.1:8000','http://localhost:8000'}
    if os.environ.get('ARBOR_DESKTOP_ORIGIN'): allowed_origins.add(os.environ['ARBOR_DESKTOP_ORIGIN'])
    if origin and origin not in allowed_origins:
        return JSONResponse({'detail':'Origin not allowed'},status_code=403)
    if request.method not in {'GET','HEAD','OPTIONS'} and request.headers.get('x-arbor-client') != 'local':
        return JSONResponse({'detail':'Local client header required'},status_code=403)
    response = await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    return response

def require(id, kind):
    item=storage.get(id,kind)
    if not item: raise HTTPException(404,'Record not found')
    return item

class ProjectInput(BaseModel):
    path: str = Field(min_length=1,max_length=4096)

class ScanInput(BaseModel):
    project_id: str
    scanners: list[Literal['semgrep','osv-scanner','gitleaks','trivy','pip-audit','ruff','biome','pmd','cppcheck','shellcheck']] = Field(min_length=1,max_length=10)
    authorized: bool
    network_acknowledged: bool
    timeout: int = Field(default=300,ge=10,le=3600)

class ReviewInput(BaseModel):
    status: Literal['open','reviewed','accepted_risk','resolved','false_positive']
    reason: str = Field(default='',max_length=2000)
    expires_at: str | None = None

@app.get('/api/health')
def health(): return {'product':'Arbor','status':'ok','version':'1.5.0','instance':os.environ.get('ARBOR_INSTANCE_ID')}

@app.get('/api/settings')
def settings(): return {'scanners':availability(),'storage':str(storage.DATA),'telemetry':False,'ai_configured':False,'dast_available':False,'timeout_default':300}

@app.post('/api/scanners/install-missing')
async def install_missing_scanners():
    try:
        return {t['name']:tool_installer.start(t['name']) for t in availability() if not t['available'] and t['installation']['supported']}
    except tool_installer.InstallError as e:raise HTTPException(422,str(e))

@app.post('/api/scanners/{name}/install')
async def install_scanner(name: Literal['semgrep','osv-scanner','gitleaks','trivy','pip-audit','ruff','biome','pmd','cppcheck','shellcheck']):
    if next(t for t in availability() if t['name']==name)['available']:
        return {'status':'completed','message':'Scanner is already available'}
    try:return tool_installer.start(name)
    except tool_installer.InstallError as e:raise HTTPException(422,str(e))

@app.get('/api/projects')
def projects(): return storage.all_records('project')

@app.post('/api/projects')
def add_project(body: ProjectInput):
    try: root=local_path(body.path)
    except (OSError,ValueError): raise HTTPException(422,'Choose an existing accessible local project directory; network shares and filesystem roots are rejected.')
    for p in storage.all_records('project'):
        if p['path']==str(root) and not p.get('archived'): return p
    return storage.save('project',{'id':secrets.token_hex(12),'name':root.name,'path':str(root),'created_at':now(),'archived':False,'discovery':discover(root)})

@app.delete('/api/projects/{id}')
def archive_project(id: str):
    p=require(id,'project')
    if any(s['project_id']==id and s['status']=='running' for s in storage.all_records('scan')): raise HTTPException(409,'Cancel the active scan before archiving')
    p['archived']=True
    return storage.save('project',p)

@app.get('/api/scans')
def scans(): return [present(s,storage.all_records('review')) for s in sorted(storage.all_records('scan'),key=lambda s:s['created_at'],reverse=True)]

@app.post('/api/scans')
async def start_scan(body: ScanInput):
    if not body.authorized or not body.network_acknowledged: raise HTTPException(422,'Confirm project authorization and scanner network behavior')
    p=require(body.project_id,'project')
    if p.get('archived'): raise HTTPException(409,'Project is archived')
    if any(s['project_id']==p['id'] and s['status']=='running' for s in storage.all_records('scan')): raise HTTPException(409,'A scan is already running for this project')
    try: root=local_path(p['path'])
    except (OSError,ValueError): raise HTTPException(422,'Project directory is no longer accessible')
    p['discovery']=discover(root); storage.save('project',p)
    scan={'id':secrets.token_hex(12),'project_id':p['id'],'created_at':now(),'status':'running','tools':[],'findings':[],'selected':list(dict.fromkeys(body.scanners)),'timeout':body.timeout,'project_snapshot':p,'finished_at':None}
    storage.save('scan',scan)
    TASKS[scan['id']]=asyncio.create_task(run_scan(scan,p))
    return scan

@app.post('/api/scans/{id}/cancel')
async def cancel_scan(id: str):
    require(id,'scan')
    task=TASKS.get(id)
    if not task: raise HTTPException(409,'Scan is not active')
    task.cancel()
    await asyncio.gather(task,return_exceptions=True)
    return require(id,'scan')

@app.patch('/api/scans/{id}/findings/{finding_id}')
def review(id: str, finding_id: str, body: ReviewInput):
    scan=present(require(id,'scan'),storage.all_records('review'))
    if scan['status']=='running': raise HTTPException(409,'Wait for the scan to finish')
    finding=next((f for f in scan['findings'] if f['id']==finding_id or finding_id in f['observation_ids']),None)
    if not finding: raise HTTPException(404,'Finding not found')
    finding_id=finding['id']
    # Review metadata is separate from immutable scanner findings.
    if body.status in {'accepted_risk','false_positive','resolved'} and len(body.reason.strip())<10:raise HTTPException(422,'Provide a review reason of at least 10 characters. Resolved is a manual decision, not a verified fix.')
    from datetime import datetime,timezone
    if body.expires_at:
        try:
            expiry=datetime.fromisoformat(body.expires_at.replace('Z','+00:00'))
            if expiry.tzinfo is None or expiry<=datetime.now(timezone.utc):raise ValueError()
        except ValueError:raise HTTPException(422,'Expiry must be a future timezone-aware ISO timestamp')
    previous=storage.get(scan['project_id']+':'+finding_id,'review')
    record=storage.save('review',{'id':scan['project_id']+':'+finding_id,'status':body.status,'reason':redact(body.reason.strip()),'expires_at':body.expires_at,'updated_at':now()})
    storage.save('audit',{'id':secrets.token_hex(12),'project_id':scan['project_id'],'issue_id':finding_id,'scan_id':id,'action':'review_changed','before':previous,'after':record,'created_at':now()})
    return record

@app.get('/api/reviews')
def reviews(): return storage.all_records('review')

@app.get('/api/compare')
def compare_scans(before: str, after: str):
    a,b=require(before,'scan'),require(after,'scan')
    if a['project_id']!=b['project_id']: raise HTTPException(422,'Only scans of the same project can be compared')
    return {**correlate_scans(a,b),'coverage_warning':'Absent means not detected with successful previous-scanner coverage. Unverified means scanner coverage is missing. Neither proves resolution.', 'before_tools':a['tools'],'after_tools':b['tools']}

@app.get('/api/projects/{id}/graph')
def project_graph(id: str, scan_id: str | None=None):
    p=require(id,'project'); findings=[]
    if scan_id:
        s=require(scan_id,'scan')
        if s['project_id']!=id: raise HTTPException(422,'Scan does not belong to this project')
        findings=present(s)['findings']; p=s.get('project_snapshot',p)
    return redact(graph(p,findings))

@app.get('/api/scans/{id}/export/{format}')
def export(id: str, format: Literal['json','csv','markdown','pdf','sarif','cyclonedx','handoff'], finding_id: str | None=None):
    s=present(require(id,'scan'),storage.all_records('review')); p=s.get('project_snapshot') or require(s['project_id'],'project')
    if finding_id and format!='handoff':raise HTTPException(422,'Finding selection is supported only for handoff reports')
    if format=='handoff' and s['status']=='running':raise HTTPException(409,'Wait for the scan to finish before preparing a handoff report')
    try:body,mime=export_report(p,s,format,finding_id)
    except ValueError:raise HTTPException(404,'Finding not found in this scan')
    extension={'markdown':'md','sarif':'sarif','cyclonedx':'cdx.json','handoff':'handoff.md'}.get(format,format)
    return Response(body,media_type=mime,headers={'Content-Disposition':f'attachment; filename="arbor-{id}.{extension}"'})

@app.get('/api/audit')
def audit(project_id: str):return sorted([r for r in storage.all_records('audit') if r['project_id']==project_id],key=lambda r:r['created_at'],reverse=True)


class ArchitectureInput(BaseModel):
    days: Literal[30, 90, 365] = 90


# One bounded architecture job at a time; separate from historical scanner records.
from threading import Lock
architecture_lock = Lock()


@app.get('/api/projects/{id}/architecture')
def get_architecture(id: str):
    require(id, 'project')
    return storage.get('architecture:' + id, 'architecture')


@app.post('/api/projects/{id}/architecture')
def analyze_architecture(id: str, body: ArchitectureInput):
    from .architecture import analyze
    project = require(id, 'project')
    if project.get('archived'):
        raise HTTPException(409, 'Project is archived')
    try:
        root = local_path(project['path'])
    except (OSError, ValueError):
        raise HTTPException(422, 'Project directory is no longer accessible')
    if not architecture_lock.acquire(blocking=False):
        raise HTTPException(409, 'Another architecture analysis is running')
    try:
        result = redact(analyze(root, body.days))
        result.update(id='architecture:' + id, project_id=id)
        return storage.save('architecture', result)
    finally:
        architecture_lock.release()


@app.get('/api/projects/{id}/architecture/export')
def export_architecture(id: str):
    import json
    require(id, 'project')
    snapshot = storage.get('architecture:' + id, 'architecture')
    if snapshot is None:
        raise HTTPException(404, 'Run an architecture analysis first')
    return Response(json.dumps(snapshot, indent=2), media_type='application/json',
                    headers={'Content-Disposition': 'attachment; filename="arbor-architecture.json"'})
