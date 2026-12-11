import json
import os
from pathlib import Path

SKIP = {'.git','node_modules','.venv','venv','.next','dist','build','__pycache__','vendor','target'}
MANIFESTS = {'package.json','package-lock.json','pnpm-lock.yaml','yarn.lock','requirements.txt','pyproject.toml','poetry.lock','Pipfile.lock','pom.xml','build.gradle','go.mod','go.sum','Cargo.toml','Cargo.lock','packages.lock.json'}
LANG = {'.c':'C','.h':'C/C++','.cpp':'C++','.hpp':'C++','.cc':'C++','.sh':'Shell','.bash':'Shell','.ksh':'Shell','.kt':'Kotlin','.py':'Python','.ts':'TypeScript','.tsx':'TypeScript','.js':'JavaScript','.jsx':'JavaScript','.java':'Java','.cs':'C#','.go':'Go','.rs':'Rust','.rb':'Ruby','.php':'PHP'}

def local_path(value):
    # Network shares and device paths are outside the local scan boundary.
    if value.startswith(('\\\\','//')): raise ValueError('Network paths are not supported')
    p = Path(value).expanduser().resolve(strict=True)
    if not p.is_dir() or p == Path(p.anchor): raise ValueError('Select a project directory, not a filesystem root')
    return p

def discover(root):
    root = Path(root).resolve()
    files, languages, frameworks, dependencies = [], set(), [], []
    truncated = False
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink())
        for name in sorted(names):
            p = Path(directory)/name
            if p.is_symlink(): continue
            rel = p.relative_to(root).as_posix()
            if len(files) >= 20000:
                truncated = True
                break
            language = LANG.get(p.suffix)
            if language: languages.add(language)
            kind = 'source'
            if name in MANIFESTS or p.suffix == '.csproj': kind = 'manifest'
            elif name.startswith('Dockerfile') or name in {'compose.yml','docker-compose.yml'}: kind = 'container'
            elif '.github/workflows/' in rel or name == '.gitlab-ci.yml': kind = 'ci'
            elif name.lower().startswith(('openapi','swagger')): kind = 'api-definition'
            elif p.suffix in {'.yaml','.yml','.toml','.json','.ini','.tf'}: kind = 'configuration'
            files.append({'path':rel,'kind':kind})
            if name == 'package.json' and p.stat().st_size < 1_000_000:
                try:
                    pkg = json.loads(p.read_text(encoding='utf-8'))
                    for dep, version in {**pkg.get('dependencies',{}), **pkg.get('devDependencies',{})}.items():
                        dependencies.append({'name':dep,'declared_version':str(version),'manifest':rel})
                        if dep in {'next','react','vue','express','fastify','@nestjs/core','svelte'}:
                            frameworks.append({'name':dep,'evidence':rel + ': dependency declaration'})
                except (ValueError, OSError, TypeError, AttributeError): pass
        if truncated: break
    managers={'package-lock.json':'npm','pnpm-lock.yaml':'pnpm','yarn.lock':'Yarn','poetry.lock':'Poetry','Pipfile.lock':'Pipenv','requirements.txt':'pip','pom.xml':'Maven','build.gradle':'Gradle','go.mod':'Go modules','Cargo.toml':'Cargo'}
    package_managers=sorted({managers[Path(f['path']).name] for f in files if Path(f['path']).name in managers})
    entry_names={'main.py','app.py','manage.py','main.go','Program.cs','main.rs','index.ts','index.js'}
    entry_points=[{'path':f['path'],'confidence':'inferred','evidence':'Common entry-point filename; execution is not established'} for f in files if Path(f['path']).name in entry_names]
    from .inventory import discover_components
    components,inventory_coverage=discover_components(root,files,dependencies)
    return {'languages':sorted(languages),'frameworks':frameworks,'files':files,'dependencies':dependencies,'package_managers':package_managers,'entry_points':entry_points,'components':components,'inventory_coverage':inventory_coverage,
            'truncated':truncated,'limitations':['Frameworks are recognized only from explicit package declarations. No reachability or exploitability is inferred.','Discovery skips symlinks and generated/vendor directories.']}

def graph(project, findings):
    nodes = [{'id':'app','type':'application','label':project['name'],'evidence':project['path']}]
    edges = []
    known = {'app'}
    def file_node(path):
        id = 'file:'+path
        if id not in known:
            known.add(id)
            nodes.append({'id':id,'type':'file','label':path,'evidence':path})
            edges.append({'source':'app','target':id,'label':'contains','inferred':False})
        return id
    for f in project['discovery']['files']:
        if f['kind'] != 'source': file_node(f['path'])
    for d in project['discovery']['dependencies']:
        id = 'dep:'+d['manifest']+':'+d['name']
        if id in known: continue
        known.add(id)
        nodes.append({'id':id,'type':'dependency','label':d['name'],'evidence':d})
        edges.append({'source':file_node(d['manifest']),'target':id,'label':'declares','inferred':False})
    for f in findings:
        id = 'finding:'+f['id']
        nodes.append({'id':id,'type':'finding','label':f['title'],'severity':f['severity'],'evidence':f})
        if f.get('file_path'):
            edges.append({'source':file_node(f['file_path']),'target':id,'label':'detected in','inferred':False})
        for d in project['discovery']['dependencies']:
            if d['name']==f.get('affected_component') and d['manifest']==f.get('file_path'):
                edges.append({'source':'dep:'+d['manifest']+':'+d['name'],'target':id,'label':'affected by','inferred':False})
    return {'nodes':nodes,'edges':edges,'limitations':project['discovery']['limitations']}
