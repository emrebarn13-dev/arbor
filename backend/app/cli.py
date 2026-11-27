"""Headless scanner execution and explicit, versioned CI policy."""
import argparse
import asyncio
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from .core import now
from .issues import present
from .scanners import TOOLS

def read_policy(path):
    policy={'version':1,'fail_severities':['critical','high'],'fail_unknown':True,'suppressions':[]}
    if path:
        data=json.loads(Path(path).read_text(encoding='utf-8'))
        if not isinstance(data,dict) or set(data)-set(policy):raise ValueError('Unknown policy fields')
        policy.update(data)
    if policy['version']!=1 or not isinstance(policy['fail_unknown'],bool):raise ValueError('Invalid policy version or fail_unknown')
    if not isinstance(policy['fail_severities'],list) or any(s not in {'critical','high','medium','low','info'} for s in policy['fail_severities']):raise ValueError('Invalid fail_severities')
    if not isinstance(policy['suppressions'],list):raise ValueError('suppressions must be an array')
    for s in policy['suppressions']:
        if not isinstance(s,dict) or not isinstance(s.get('issue_id'),str) or not s['issue_id'] or not isinstance(s.get('reason'),str) or len(s['reason'].strip())<10 or not isinstance(s.get('expires_at'),str):raise ValueError('Every suppression requires issue_id, reason (10+ characters), and timezone-aware expires_at')
        expiry=datetime.fromisoformat(s['expires_at'].replace('Z','+00:00'))
        if expiry.tzinfo is None:raise ValueError('Suppression expiry requires timezone')
    return policy

def gate(scan,policy):
    active={s['issue_id'] for s in policy['suppressions'] if datetime.fromisoformat(s['expires_at'].replace('Z','+00:00'))>datetime.now(timezone.utc)}
    blocked=[f['id'] for f in scan['findings'] if f['id'] not in active and (f['severity'] in policy['fail_severities'] or (policy['fail_unknown'] and (f['severity']=='unknown' or f.get('needs_triage'))))]
    # Incomplete execution always wins over a passing or failing finding policy.
    code=2 if scan['status']!='completed' else 1 if blocked else 0
    return {'exit_code':code,'blocked_issue_ids':blocked,'suppressed_issue_ids':sorted(active & {f['id'] for f in scan['findings']}),'policy':policy,'scan_status':scan['status'],'issue_count':len(scan['findings']),'observation_count':scan['observation_count']}

def main(argv=None):
    parser=argparse.ArgumentParser(description='Arbor headless scan. Exit 0=pass, 1=policy blocked, 2=execution/configuration incomplete.')
    parser.add_argument('path',help='Existing local project directory')
    parser.add_argument('--scanners',nargs='+',choices=list(TOOLS),default=['semgrep','osv-scanner','gitleaks'])
    parser.add_argument('--authorized',action='store_true',required=True,help='Confirm you are authorized to scan this project')
    parser.add_argument('--network-acknowledged',action='store_true',required=True,help='Acknowledge scanner rule/database downloads and advisory queries')
    parser.add_argument('--output',required=True,help='Report directory outside the scanned project')
    parser.add_argument('--data-dir',help='Separate SQLite history directory, outside the scanned project')
    parser.add_argument('--policy',help='Version 1 JSON policy; default blocks high/critical and untriaged findings')
    parser.add_argument('--timeout',type=int,default=300)
    parser.add_argument('--semgrep-rules',help='Existing local Semgrep rule file; default p/security-audit')
    args=parser.parse_args(argv)
    try:
        from .discovery import local_path,discover
        root=local_path(args.path);out=Path(args.output).resolve()
        if out==root or root in out.parents:raise ValueError('Report directory must be outside scanned project')
        if not 10<=args.timeout<=3600:raise ValueError('Timeout must be 10..3600')
        data=Path(args.data_dir).resolve() if args.data_dir else out/'history'
        if data==root or root in data.parents:raise ValueError('Data directory must be outside scanned project')
        os.environ['ARBOR_DATA_DIR']=str(data)
        if args.semgrep_rules:
            rules=Path(args.semgrep_rules).resolve(strict=True)
            if not rules.is_file():raise ValueError('Semgrep rules must be a local file')
            os.environ['ARBOR_SEMGREP_RULES']=str(rules)
        policy=read_policy(args.policy)
        from . import storage
        from .runner import run_scan
        from .reporting import export_report
        import hashlib
        project={'id':hashlib.sha256(str(root).encode()).hexdigest()[:24],'name':root.name,'path':str(root),'discovery':discover(root),'created_at':now(),'archived':False}
        storage.save('project',project)
        scan={'id':secrets.token_hex(12),'project_id':project['id'],'created_at':now(),'status':'running','selected':list(dict.fromkeys(args.scanners)),'timeout':args.timeout,'tools':[],'findings':[],'project_snapshot':project}
        storage.save('scan',scan)
        asyncio.run(run_scan(scan,project))
        view=present(scan);summary=gate(view,policy)
        # Policy suppressions are exported with their recorded reason and expiry.
        suppression={s['issue_id']:s for s in policy['suppressions']}
        for f in view['findings']:
            if f['id'] in summary['suppressed_issue_ids']:f.update(status='accepted_risk',review=suppression[f['id']])
        out.mkdir(parents=True,exist_ok=True)
        for fmt,name in [('json','arbor.json'),('sarif','arbor.sarif'),('cyclonedx','arbor.cdx.json'),('handoff','arbor.handoff.md')]:
            (out/name).write_bytes(export_report(project,view,fmt)[0])
        (out/'gate.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
        print(json.dumps({k:v for k,v in summary.items() if k!='policy'}))
        return summary['exit_code']
    except Exception:
        print(json.dumps({'exit_code':2,'error':'Invalid configuration or report I/O failure. Check paths, policy schema and permissions; no successful coverage is claimed.'}))
        return 2

if __name__=='__main__':raise SystemExit(main())
