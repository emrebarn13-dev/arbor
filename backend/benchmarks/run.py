"""Run real Semgrep against inert, labelled Python source files. Never imports the corpus."""
import argparse
import asyncio
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--rules',required=True,help='Local snapshot of the production p/security-audit pack')
    p.add_argument('--data-dir',required=True,help='Arbor data directory containing installed Semgrep, or use PATH')
    p.add_argument('--output',required=True)
    p.add_argument('--rules-source',nargs='+',default=['https://semgrep.dev/c/p/security-audit','Arbor app/rules/python-sql.json v1'])
    a=p.parse_args();rules=Path(a.rules).resolve(strict=True);out=Path(a.output).resolve();root=out/'corpus';root.mkdir(parents=True,exist_ok=True)
    os.environ['ARBOR_DATA_DIR']=str(Path(a.data_dir).resolve());os.environ['ARBOR_SEMGREP_RULES']=str(rules)
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    from app.runner import run_tool
    from app.scanners import command
    from app.core import now
    cases=[]
    command_positive=[
        'import os\ndef view(request):\n    os.system(request.GET["command"])\n',
        'import subprocess\ndef view(request):\n    subprocess.run(request.GET["command"], shell=True)\n',
        'import subprocess\ndef view(request):\n    subprocess.check_output(request.GET["command"], shell=True)\n',
        'import os\ndef view(request):\n    value=request.GET["command"]\n    os.system(value)\n',
    ]
    command_negative=[
        'import subprocess\ndef view(request):\n    subprocess.run(["echo",request.GET["value"]],shell=False)\n',
        'import subprocess\ndef view(request):\n    subprocess.check_output(["echo",request.GET["value"]])\n',
        'def view(request):\n    return request.GET["command"]\n',
        'def view(request):\n    return "os.system(value) is documentation"\n',
    ]
    sql_positive=[
        'from django.db import connection\ndef view(request):\n    name=request.GET["name"]\n    with connection.cursor() as cursor:\n        cursor.execute("SELECT name FROM users WHERE name = \'" + name + "\'")\n',
        'from django.db import connection\ndef view(request):\n    with connection.cursor() as cursor:\n        cursor.execute("SELECT name FROM users WHERE name = \'%s\'" % request.GET["name"])\n',
        'from django.db import connection\ndef view(request):\n    with connection.cursor() as cursor:\n        cursor.execute(f"SELECT name FROM users WHERE name = \'{request.GET[\'name\']}\'")\n',
        'from django.db import connection\ndef view(request):\n    sql="SELECT name FROM users WHERE name = \'{}\'".format(request.GET["name"])\n    with connection.cursor() as cursor:\n        cursor.execute(sql)\n',
    ]
    sql_negative=[
        'from django.db import connection\ndef view(request):\n    with connection.cursor() as cursor:\n        cursor.execute("SELECT name FROM users WHERE name = %s",[request.GET["name"]])\n',
        'from django.db import connection\ndef view(request):\n    with connection.cursor() as cursor:\n        cursor.execute("SELECT name FROM users")\n',
        'def view(request):\n    return {"name":request.GET["name"]}\n',
        'def documentation():\n    return "cursor.execute SQL example"\n',
    ]
    for cwe,positive,negative in [('CWE-78',command_positive,command_negative),('CWE-89',sql_positive,sql_negative)]:
        for expected,items in [(True,positive),(False,negative)]:
            for i,source in enumerate(items):
                name=f'{cwe.lower()}_{"positive" if expected else "negative"}_{i+1}.py'
                # Compile only for syntax verification. The generated code is never executed.
                compile(source,name,'exec');(root/name).write_text(source,encoding='utf-8')
                cases.append({'path':name,'cwe':cwe,'expected':expected,'sha256':hashlib.sha256(source.encode()).hexdigest()})
    result=asyncio.run(run_tool('semgrep',root,300))
    version=subprocess.run(command('semgrep',root)[:command('semgrep',root).index('scan')]+['--version'],capture_output=True,text=True,timeout=30).stdout.strip()
    totals={c:{k:0 for k in ['TP','FP','FN','TN']} for c in ['CWE-78','CWE-89']}
    for case in cases:
        matched=[f for f in result['findings'] if f.get('file_path')==case['path'] and case['cwe'] in f.get('cwes',[])]
        case['detected']=bool(matched);case['rules']=sorted({f['rule_id'] for f in matched})
        key=('TP' if case['expected'] else 'FP') if matched else ('FN' if case['expected'] else 'TN')
        totals[case['cwe']][key]+=1
    for metric in totals.values():
        metric['precision']=metric['TP']/(metric['TP']+metric['FP']) if metric['TP']+metric['FP'] else None
        metric['recall']=metric['TP']/(metric['TP']+metric['FN']) if metric['TP']+metric['FN'] else None
    report={'created_at':now(),'scanner':'semgrep','scanner_version':version,'execution_status':result['status'],'rules_source':a.rules_source,'rules_sha256':hashlib.sha256(rules.read_bytes()).hexdigest(),'rules_bytes':rules.stat().st_size,'metrics':totals if result['status']=='completed' else None,'cases':cases,'observations':result['findings'],'limitations':['16 synthetic Python cases across two CWEs; not a general detection accuracy estimate.','Corpus labels cover local examples only; no interprocedural, framework-wide or runtime exploitability validation.','Rules snapshot is not redistributed; reproduce using a separately retrieved snapshot with the recorded hash.']}
    (out/'results.json').write_text(json.dumps(report,indent=2),encoding='utf-8');print(json.dumps({k:v for k,v in report.items() if k not in {'cases','observations'}}))
    return 0 if result['status']=='completed' else 2

if __name__=='__main__':raise SystemExit(main())
