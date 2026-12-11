"""Scanner adapters retain supported evidence fields, never raw secret snippets."""
import hashlib
from .core import normalize

def strings(value):return [value] if isinstance(value,str) else [v for v in (value or []) if isinstance(v,str)]
def vectors(value,source):
    if isinstance(value,str):return [{'vector':value,'source':source}] if value.startswith('CVSS:') else []
    if isinstance(value,list):return [i for v in value for i in vectors(v.get('score',v.get('vector')) if isinstance(v,dict) else v,source)]
    if isinstance(value,dict):return [i for key,v in value.items() for i in vectors(v,source+':'+key)]
    return []

def locations(trace):
    result=[];budget=[1000]
    def walk(v):
        budget[0]-=1
        if budget[0]<0 or len(result)>=50:return
        if isinstance(v,dict):
            if isinstance(v.get('path'),str) and isinstance(v.get('start'),dict) and isinstance(v['start'].get('line'),int):
                result.append({'file_path':v['path'],'line_start':v['start']['line'],'line_end':(v.get('end') or {}).get('line')})
            for child in v.values():walk(child)
        elif isinstance(v,list):
            for child in v:walk(child)
    walk(trace)
    return result

def ecosystem(value):return {'pip':'pypi','pypi':'pypi','python':'pypi','npm':'npm','node-pkg':'npm','gomod':'go','go':'go','cargo':'cargo','crates.io':'cargo','maven':'maven','nuget':'nuget'}.get(str(value or '').lower())

def parse(name,doc):
    out=[]
    def add(**kw):out.append(normalize(name,**kw))
    if name=='pmd':
        if not isinstance(doc,dict) or not isinstance(doc.get('files'),list):raise ValueError('Scanner PMD returned an invalid report')
        if doc.get('processingErrors') or doc.get('configurationErrors'):raise ValueError('Scanner PMD reported incomplete analysis')
        for file in doc['files']:
            for r in file['violations']:
                add(title=r['description'][:160],description=r['description'],category='reliability',rule_id=r['rule'],
                    original_severity=str(r.get('priority')),file_path=file['filename'],line_start=r['beginline'],line_end=r['endline'],
                    evidence={'rule':r['rule'],'ruleset':r.get('ruleset'),'analysis':'Static Java diagnostic; not a confirmed runtime failure'},
                    remediation='Review the Java expression and intended behavior, apply a minimal correction, and add a regression test. No project build or full classpath type analysis was performed.',
                    references=[r['externalInfoUrl']] if r.get('externalInfoUrl') else [])
    elif name=='shellcheck':
        if not isinstance(doc,list):raise ValueError('Scanner ShellCheck returned an invalid report')
        for r in doc:
            add(title=r['message'][:160],description=r['message'],category='reliability',rule_id='SC'+str(r['code']),
                original_severity=r['level'],file_path=r['file'],line_start=r['line'],line_end=r['endLine'],
                evidence={'rule':'SC'+str(r['code']),'analysis':'Static shell diagnostic; script was not executed'},
                remediation='Review quoting, expansion and control flow against the intended shell. Apply a minimal correction and test in an isolated environment. External sourced files were not followed.',
                references=['https://www.shellcheck.net/wiki/SC'+str(r['code'])])
    elif name=='cppcheck':
        import xml.etree.ElementTree as ET
        if '<!DOCTYPE' in doc or '<!ENTITY' in doc:raise ValueError('Scanner Cppcheck returned unsafe XML')
        try:report=ET.fromstring(doc)
        except ET.ParseError:raise ValueError('Scanner Cppcheck returned malformed XML') from None
        if report.tag!='results' or report.find('errors') is None:raise ValueError('Scanner Cppcheck returned an invalid report')
        for r in report.findall('errors/error'):
            if r.get('id') in {'internalError','cppcheckError'}:raise ValueError('Scanner Cppcheck reported incomplete analysis')
            if r.get('severity') not in {'error','warning','portability'}:continue
            loc=r.find('location')
            add(title=(r.get('msg') or r.attrib['id'])[:160],description=r.get('verbose') or r.get('msg'),category='reliability',rule_id=r.attrib['id'],
                original_severity=r.get('severity'),file_path=loc.get('file') if loc is not None else None,
                line_start=int(loc.get('line','0')) or None if loc is not None else None,
                evidence={'rule':r.attrib['id'],'analysis':'Static C/C++ diagnostic; no build configuration was imported'},
                remediation='Verify the reported C/C++ behavior against the actual compiler, macros and include paths. Correct the issue and add a regression test. Missing build context may affect accuracy.',
                references=['https://cppcheck.sourceforge.io/manual.html'])
    elif name=='ruff':
        if not isinstance(doc,list):raise ValueError('Scanner Ruff returned an invalid report')
        for r in doc:
            code=r['code']
            add(title=r['message'][:160],description=r['message'],category='reliability',rule_id=code,
                rule_level='warning',original_severity='warning',file_path=r['filename'],
                line_start=r['location']['row'],line_end=r['end_location']['row'],
                evidence={'rule':code,'analysis':'Static correctness diagnostic; not a confirmed runtime failure'},
                remediation='Inspect the reported Python expression and rule documentation. Apply a minimal correction and add a regression test. Arbor does not apply automatic fixes.',
                references=['https://docs.astral.sh/ruff/rules/'])
    elif name=='biome':
        if not isinstance(doc,dict) or not isinstance(doc.get('diagnostics'),list):raise ValueError('Scanner Biome returned an invalid report')
        if doc.get('summary',{}).get('diagnosticsNotPrinted',0):raise ValueError('Scanner Biome report was truncated')
        for r in doc['diagnostics']:
            code=r['category']
            if not code.startswith(('lint/','parse')):raise ValueError('Scanner Biome reported an operational diagnostic')
            loc=r.get('location') or {};start=loc.get('start') or {};end=loc.get('end') or {}
            add(title=r['message'][:160],description=r['message'],category='reliability',rule_id=code,
                original_severity=r.get('severity'),rule_level=r.get('severity'),file_path=loc.get('path'),
                line_start=start.get('line'),line_end=end.get('line'),
                evidence={'rule':code,'analysis':'Static correctness diagnostic; not a confirmed runtime failure'},
                remediation='Inspect the JavaScript/TypeScript expression and rule documentation. Verify intended behavior with a regression test. This analysis is not a full TypeScript type check.',
                references=['https://biomejs.dev/linter/rules/'])
    elif name=='semgrep':
        for r in doc['results']:
            x=r['extra'];m=x.get('metadata') or {};fingerprint=x.get('fingerprint')
            add(title=x.get('message',r['check_id']).split('. ',1)[0][:160],description=x.get('message'),category='sast',severity=m.get('impact') or x.get('severity'),original_severity=x.get('severity'),rule_level=x.get('severity'),confidence=m.get('confidence'),rule_id=r['check_id'],file_path=r['path'],line_start=r['start']['line'],line_end=r['end']['line'],cwes=strings(m.get('cwe')),cvss=vectors(m.get('cvss'),'semgrep metadata'),scanner_fingerprint=hashlib.sha256(fingerprint.encode()).hexdigest() if isinstance(fingerprint,str) else None,dataflow=locations(x.get('dataflow_trace')),evidence={'rule':r['check_id'],'location':r['path'],'line':r['start']['line'],'impact':m.get('impact'),'likelihood':m.get('likelihood')},remediation=m.get('remediation'),references=strings(m.get('references')))
    elif name=='gitleaks':
        for r in doc:
            add(title='Potential credential: '+r['RuleID'],category='secret',rule_id=r['RuleID'],file_path=r['File'],line_start=r['StartLine'],line_end=r.get('EndLine'),evidence={'detector':r['RuleID'],'preview':'[REDACTED]'},remediation='Revoke or rotate the credential, remove it from source, and review its usage. Removing the text alone does not revoke access.')
    elif name=='osv-scanner':
        for result in doc['results']:
            for entry in result.get('packages',[]):
                p=entry['package']
                for v in entry.get('vulnerabilities',[]):
                    affected=[a for a in v.get('affected',[]) if (not a.get('package',{}).get('name') or a['package']['name']==p['name']) and (not a.get('package',{}).get('ecosystem') or a['package']['ecosystem']==p.get('ecosystem'))]
                    fixed=sorted({e['fixed'] for a in affected for ran in a.get('ranges',[]) for e in ran.get('events',[]) if e.get('fixed')})
                    add(title=v.get('summary') or v['id'],description=v.get('details'),category='dependency',vulnerability_id=v['id'],aliases=strings(v.get('aliases')),affected_component=p['name'],ecosystem=ecosystem(p.get('ecosystem')),purl=p.get('purl'),installed_version=p.get('version'),file_path=result.get('source',{}).get('path'),fixed_version=', '.join(fixed) or None,severity=(v.get('database_specific') or {}).get('severity'),cvss=vectors(v.get('severity',[]),'OSV advisory '+v['id']),cwes=strings((v.get('database_specific') or {}).get('cwe_ids')),evidence={'advisory':v['id'],'package':p,'affected_ranges':[a.get('ranges',[]) for a in affected]},references=[r['url'] for r in v.get('references',[]) if 'url' in r])
    elif name=='pip-audit':
        for p in doc['dependencies']:
            for v in p.get('vulns',[]):
                add(title=v['id']+' in '+p['name'],description=v.get('description'),category='dependency',vulnerability_id=v['id'],aliases=strings(v.get('aliases')),affected_component=p['name'],ecosystem='pypi',installed_version=p['version'],fixed_version=', '.join(v.get('fix_versions',[])) or None,file_path='requirements.txt',evidence={'package':p['name'],'version':p['version'],'advisory':v['id']})
    elif name=='trivy':
        for r in doc.get('Results',[]):
            for v in r.get('Vulnerabilities',[]):
                cvss=[item for owner,entry in (v.get('CVSS') or {}).items() for key,value in entry.items() if key.endswith('Vector') for item in vectors(value,'Trivy '+owner)]
                add(title=v.get('Title') or v['VulnerabilityID'],description=v.get('Description'),category='dependency',severity=v.get('Severity'),vulnerability_id=v['VulnerabilityID'],aliases=strings(v.get('Aliases')),cwes=strings(v.get('CweIDs')),cvss=cvss,affected_component=v.get('PkgName'),ecosystem=ecosystem(r.get('Type')),purl=(v.get('PkgIdentifier') or {}).get('PURL'),installed_version=v.get('InstalledVersion'),fixed_version=v.get('FixedVersion') or None,file_path=r.get('Target'),evidence={'advisory':v['VulnerabilityID'],'target':r.get('Target'),'severity_source':v.get('SeveritySource'),'package_id':v.get('PkgID')},references=strings(v.get('References')))
            for v in r.get('Misconfigurations',[]):
                cause=v.get('CauseMetadata') or {}
                add(title=v.get('Title',v['ID']),category='configuration',severity=v.get('Severity'),rule_id=v['ID'],file_path=r.get('Target'),line_start=cause.get('StartLine'),line_end=cause.get('EndLine'),description=v.get('Description'),remediation=v.get('Resolution'),evidence={'rule':v['ID'],'message':v.get('Message')},references=strings(v.get('References')))
            for v in r.get('Secrets',[]):
                add(title='Potential credential: '+v['RuleID'],category='secret',severity=v.get('Severity'),rule_id=v['RuleID'],file_path=r.get('Target'),line_start=v.get('StartLine'),line_end=v.get('EndLine'),evidence={'detector':v['RuleID'],'preview':'[REDACTED]'})
    return out
