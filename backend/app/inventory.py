import json
import re
from pathlib import Path
from urllib.parse import quote

def package_url(ecosystem,name,version=None):
    kinds={'npm':'npm','pypi':'pypi','go':'golang','cargo':'cargo','maven':'maven','nuget':'nuget'}
    kind=kinds.get((ecosystem or '').lower())
    if not kind or not name:return None
    if kind=='pypi':name=re.sub(r'[-_.]+','-',name).lower()
    if kind=='maven' and ':' in name:name=name.replace(':','/',1)
    return 'pkg:'+kind+'/'+quote(name,safe='/')+('@'+quote(version,safe='') if version else '')

def discover_components(root,files,declared):
    result=[];coverage=[]
    def add(name,version,ecosystem,manifest,source,constraint=None):
        result.append({'name':name,'version':version,'ecosystem':ecosystem,'manifest':manifest,'source':source,'declared_constraint':constraint,'purl':package_url(ecosystem,name,version)})
    for d in declared:
        version=d['declared_version']
        exact=bool(re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][\w.-]+)?',version))
        add(d['name'],version if exact else None,'npm',d['manifest'],'package.json declaration',version)
    for f in files:
        if f['kind']!='manifest':continue
        rel=f['path'];path=Path(root)/rel;status='unsupported'
        try:
            if path.stat().st_size>10*1024*1024:
                coverage.append({'manifest':rel,'status':'skipped_size_limit'});continue
            if path.name=='package-lock.json':
                doc=json.loads(path.read_text(encoding='utf-8'));packages=doc.get('packages')
                if isinstance(packages,dict):
                    for location,p in list(packages.items())[:20000]:
                        if not location or p.get('link'):continue
                        name=p.get('name') or location.rsplit('node_modules/',1)[-1]
                        if p.get('version') and name:add(name,str(p['version']),'npm',rel,'package-lock resolved record')
                    status='parsed' if len(packages)<=20000 else 'partial_size_limit'
            elif path.name=='requirements.txt':
                status='parsed'
                for line in path.read_text(encoding='utf-8').splitlines():
                    line=line.strip()
                    if not line or line.startswith('#'):continue
                    match=re.fullmatch(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)',line)
                    if match:add(match[1],match[2],'pypi',rel,'requirements pin')
                    else:status='partial_unsupported_syntax'
            elif path.name=='package.json':
                doc=json.loads(path.read_text(encoding='utf-8'))
                if not isinstance(doc,dict) or any(not isinstance(doc.get(k,{}),dict) for k in ['dependencies','devDependencies']):raise ValueError('Invalid package manifest')
                status='declarations_only'
        except (ValueError,OSError,TypeError,AttributeError):status='parse_error'
        coverage.append({'manifest':rel,'status':status})
    return result,coverage

def scanner_components(name,doc):
    from .parsers import ecosystem
    result=[]
    def add(package,ecosystem,manifest,version,purl=None):
        if package and version:result.append({'name':package,'version':version,'ecosystem':ecosystem,'manifest':manifest,'source':name+' output','purl':purl or package_url(ecosystem,package,version)})
    if name=='osv-scanner':
        for r in doc.get('results',[]):
            for entry in r.get('packages',[]):
                p=entry['package'];add(p['name'],ecosystem(p.get('ecosystem')),r.get('source',{}).get('path'),p.get('version'),p.get('purl'))
    elif name=='pip-audit':
        for p in doc.get('dependencies',[]):add(p['name'],'pypi','requirements.txt',p.get('version'))
    elif name=='trivy':
        from .parsers import ecosystem
        for r in doc.get('Results',[]):
            for p in r.get('Packages',[]):add(p['Name'],ecosystem(r.get('Type')),r.get('Target'),p.get('Version'),(p.get('Identifier') or {}).get('PURL'))
    return result
